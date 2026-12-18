#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <sys/time.h>
#include <time.h>

#include "config.h"
#include "upnphttp.h"
#include "upnpsoap.h"
#include "upnputils.h"
#include "upnp_relay/relay.h"
#include "upnp_relay/public_ip.h"
#include "upnp_relay/worker.h"
#include "upnp_relay/util.h"

#define PUBLIC_IP_TTL_S 60
#define PUBLIC_IP_RETRY_S 10
#define PUBLIC_IP_MAX_WAITERS 8

struct waiter {
	struct upnphttp *http;
	char action[24];
	char ns[96];
	time_t since;
};

static char g_ip[46];
static int g_have = 0;
static time_t g_last_ok = 0;
static time_t g_last_attempt = 0;
static int g_inflight = 0;
static char g_last_error[96];
static struct waiter g_waiters[PUBLIC_IP_MAX_WAITERS];
static int g_nwaiters = 0;

const char *
public_ip_cached(void)
{
	return g_have ? g_ip : NULL;
}

void
public_ip_reset(void)
{
	g_ip[0] = '\0';
	g_have = 0;
	g_last_ok = 0;
	g_last_attempt = 0;
	g_inflight = 0;
	g_last_error[0] = '\0';
	g_nwaiters = 0;
}

void
public_ip_init(void)
{
	public_ip_reset();
	if (relay_public_ip_enabled())
		public_ip_kick();
}

void
public_ip_kick(void)
{
	unsigned long id;
	if (g_inflight)
		return;
	if (!relay_public_ip_enabled())
		return;
	g_last_attempt = upnp_time();
	id = worker_submit(RELAY_TASK_GET_EXT_IP, 0, 0, 0, NULL);
	if (id) {
		g_inflight = 1;
	} else {
		relay_log_rl("pubip_submit", 30, LOG_WARNING,
		             "upnp-relay: failed to submit GetExternalIPAddress task");
	}
}

static void
send_ext_ip_ok(struct upnphttp *h, const char *action, const char *ns)
{
	char body[384];
	int len = snprintf(body, sizeof(body),
	                   "<u:%sResponse xmlns:u=\"%s\">"
	                   "<NewExternalIPAddress>%s</NewExternalIPAddress>"
	                   "</u:%sResponse>",
	                   action, ns, g_have ? g_ip : "", action);
	if (len <= 0 || len >= (int)sizeof(body)) {
		SoapError(h, UPNP_ERR_501_ACTION_FAILED);
		return;
	}
	relay_send_soap_response(h, body, len);
}

void
public_ip_soap(struct upnphttp *h, const char *action, const char *ns)
{
	time_t now = upnp_time();
	if (g_have) {
		send_ext_ip_ok(h, action, ns);
		if (now - g_last_ok >= PUBLIC_IP_TTL_S)
			public_ip_kick();
		return;
	}
	if (g_nwaiters < PUBLIC_IP_MAX_WAITERS) {
		struct waiter *w = &g_waiters[g_nwaiters];
		w->http = h;
		snprintf(w->action, sizeof(w->action), "%s", action ? action : "GetExternalIPAddress");
		snprintf(w->ns, sizeof(w->ns), "%s", ns ? ns : "");
		w->since = now;
		g_nwaiters++;
	} else {
		SoapError(h, UPNP_ERR_501_ACTION_FAILED);
		return;
	}
	public_ip_kick();
	if (!g_inflight && !g_have) {
		/* kick failed: answer all waiters with 501 */
		int i;
		for (i = 0; i < g_nwaiters; i++)
			SoapError(g_waiters[i].http, UPNP_ERR_501_ACTION_FAILED);
		g_nwaiters = 0;
	}
}

static void
flush_waiters(int ok)
{
	int i;
	for (i = 0; i < g_nwaiters; i++) {
		struct waiter *w = &g_waiters[i];
		if (ok && g_have)
			send_ext_ip_ok(w->http, w->action, w->ns);
		else
			SoapError(w->http, UPNP_ERR_501_ACTION_FAILED);
	}
	g_nwaiters = 0;
}

void
public_ip_on_result(int ok, const char *ip, const char *err)
{
	time_t now = upnp_time();
	g_inflight = 0;
	if (ok && ip && ip[0]) {
		snprintf(g_ip, sizeof(g_ip), "%s", ip);
		g_have = 1;
		g_last_ok = now;
		g_last_error[0] = '\0';
	} else {
		snprintf(g_last_error, sizeof(g_last_error), "%s", err ? err : "upstream error");
		relay_log_rl("pubip_fail", 30, LOG_WARNING,
		             "upnp-relay: GetExternalIPAddress failed: %s", g_last_error);
	}
	if (g_nwaiters > 0)
		flush_waiters(g_have && g_last_ok == now);
}

void
public_ip_tick(time_t now)
{
	int i;
	/* fallback timeout for waiting requests */
	if (g_nwaiters > 0) {
		int maxwait = relay_cfg.upstream_timeout_ms / 1000 + 3;
		if (now - g_waiters[0].since >= maxwait) {
			relay_log_rl("pubip_wait_timeout", 30, LOG_WARNING,
			             "upnp-relay: GetExternalIPAddress wait timed out");
			for (i = 0; i < g_nwaiters; i++)
				SoapError(g_waiters[i].http, UPNP_ERR_501_ACTION_FAILED);
			g_nwaiters = 0;
		}
	}
	if (!relay_public_ip_enabled() || g_inflight)
		return;
	if (g_have) {
		if (now - g_last_ok >= PUBLIC_IP_TTL_S)
			public_ip_kick();
	} else {
		if (g_last_attempt == 0 || now - g_last_attempt >= PUBLIC_IP_RETRY_S)
			public_ip_kick();
	}
}

int
public_ip_next_due(time_t now)
{
	long d;
	if (!relay_public_ip_enabled())
		return -1;
	if (g_nwaiters > 0) {
		long maxwait = relay_cfg.upstream_timeout_ms / 1000 + 3;
		d = maxwait - (long)(now - g_waiters[0].since);
		return d > 0 ? (int)d : 0;
	}
	if (g_inflight)
		return -1;
	if (g_have) {
		d = PUBLIC_IP_TTL_S - (long)(now - g_last_ok);
		return d > 0 ? (int)d : 0;
	}
	if (g_last_attempt == 0)
		return 0;
	d = PUBLIC_IP_RETRY_S - (long)(now - g_last_attempt);
	return d > 0 ? (int)d : 0;
}
