#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "upnpglobalvars.h"
#include "upnphttp.h"
#include "upnpsoap.h"
#include "upnpredirect.h"
#include "commonrdr.h"
#include "upnppermissions.h"
#include "upnpreplyparse.h"
#include "upnputils.h"
#include "upnp_relay/relay.h"
#include "upnp_relay/registry.h"
#include "upnp_relay/pending.h"
#include "upnp_relay/worker.h"
#include "upnp_relay/upstream.h"
#include "upnp_relay/public_ip.h"
#include "upnp_relay/util.h"

struct relay_config relay_cfg = {
	1,    /* cascade */
	1,    /* public_ip */
	1500, /* upstream_timeout_ms */
	1000, /* upstream_discovery_ms */
	600,  /* upstream_cache_ttl_s */
	4,    /* workers */
	2000  /* shutdown_timeout_ms */
};

static int g_initialized = 0;

void
relay_config_defaults(void)
{
	relay_cfg.cascade = 1;
	relay_cfg.public_ip = 1;
	relay_cfg.upstream_timeout_ms = 1500;
	relay_cfg.upstream_discovery_ms = 1000;
	relay_cfg.upstream_cache_ttl_s = 600;
	relay_cfg.workers = 4;
	relay_cfg.shutdown_timeout_ms = 2000;
}

static void
relay_sanitize_config(void)
{
	if (relay_cfg.upstream_timeout_ms < 200)
		relay_cfg.upstream_timeout_ms = 200;
	if (relay_cfg.upstream_timeout_ms > 10000)
		relay_cfg.upstream_timeout_ms = 10000;
	if (relay_cfg.upstream_discovery_ms < 100)
		relay_cfg.upstream_discovery_ms = 100;
	if (relay_cfg.upstream_discovery_ms > 5000)
		relay_cfg.upstream_discovery_ms = 5000;
	if (relay_cfg.upstream_cache_ttl_s < 10)
		relay_cfg.upstream_cache_ttl_s = 10;
	if (relay_cfg.workers < 1)
		relay_cfg.workers = 1;
	if (relay_cfg.workers > 32)
		relay_cfg.workers = 32;
	if (relay_cfg.shutdown_timeout_ms < 100)
		relay_cfg.shutdown_timeout_ms = 100;
	if (relay_cfg.shutdown_timeout_ms > 30000)
		relay_cfg.shutdown_timeout_ms = 30000;
}

int
relay_cascade_enabled(void)
{
	return relay_cfg.cascade ? 1 : 0;
}

int
relay_public_ip_enabled(void)
{
	return (relay_cfg.public_ip && relay_cfg.cascade) ? 1 : 0;
}

const char *
relay_public_ip_cached(void)
{
	if (!relay_public_ip_enabled())
		return NULL;
	return public_ip_cached();
}

static const char *
relay_proto_s(int proto)
{
	return proto == 17 ? "UDP" : "TCP";
}

static int
relay_is_numeric(const char *s)
{
	if (!s || *s == '\0')
		return 0;
	while (*s) {
		if (!isdigit((unsigned char)*s))
			return 0;
		s++;
	}
	return 1;
}

/* ---------------------------------------------------------------- SOAP response */

void
relay_send_soap_response(struct upnphttp *h, const char *inner_body, int len)
{
	static const char beforebody[] =
		"<?xml version=\"1.0\"?>\r\n"
		"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
		"s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
		"<s:Body>";
	static const char afterbody[] =
		"</s:Body>"
		"</s:Envelope>\r\n";
	int r = BuildHeader_upnphttp(h, 200, "OK",
	                             (int)(sizeof(beforebody) - 1 + len + sizeof(afterbody) - 1));
	if (r >= 0) {
		memcpy(h->res_buf + h->res_buflen, beforebody, sizeof(beforebody) - 1);
		h->res_buflen += (int)sizeof(beforebody) - 1;
		memcpy(h->res_buf + h->res_buflen, inner_body, (size_t)len);
		h->res_buflen += len;
		memcpy(h->res_buf + h->res_buflen, afterbody, sizeof(afterbody) - 1);
		h->res_buflen += (int)sizeof(afterbody) - 1;
	} else {
		BuildResp2_upnphttp(h, 500, "Internal Server Error", NULL, 0);
	}
	SendRespAndClose_upnphttp(h);
}

static void
relay_respond_add_ok(struct upnphttp *h, const char *action, const char *ns,
                     int any_port, unsigned short eport)
{
	char body[512];
	int len;
	if (any_port)
		len = snprintf(body, sizeof(body),
		               "<u:%sResponse xmlns:u=\"%s\">"
		               "<NewReservedPort>%hu</NewReservedPort>"
		               "</u:%sResponse>", action, ns, eport, action);
	else
		len = snprintf(body, sizeof(body), "<u:%sResponse xmlns:u=\"%s\"/>", action, ns);
	if (len <= 0 || len >= (int)sizeof(body)) {
		SoapError(h, UPNP_ERR_501_ACTION_FAILED);
		return;
	}
	relay_send_soap_response(h, body, len);
}

static void
relay_respond_delete_ok(struct upnphttp *h, const char *action, const char *ns)
{
	char body[384];
	int len = snprintf(body, sizeof(body),
	                   "<u:%sResponse xmlns:u=\"%s\"></u:%sResponse>", action, ns, action);
	if (len <= 0 || len >= (int)sizeof(body)) {
		SoapError(h, UPNP_ERR_501_ACTION_FAILED);
		return;
	}
	relay_send_soap_response(h, body, len);
}

/* ---------------------------------------------------------------- request parsing */

struct add_parse {
	char rhost[48];
	char iaddr[16];
	unsigned short iport;
	unsigned short eport;
	unsigned short requested_eport;
	int proto;
	char proto_s[4];
	char desc[80];
	unsigned int lease;
};

static int
relay_parse_add(struct upnphttp *h, int any_port, struct add_parse *r)
{
	struct NameValueParserData data;
	char *int_ip, *int_port, *ext_port, *protocol, *desc, *leaseduration_str, *r_host;
	long ld;
	struct in_addr result_ip;
	int rc = 0;

	memset(r, 0, sizeof(*r));
	ParseNameValue(h->req_buf + h->req_contentoff, h->req_contentlen, &data);
	int_ip = GetValueFromNameValueList(&data, "NewInternalClient");
	if (int_ip) {
		while (int_ip[0] == ' ')
			int_ip++;
	}
	r_host = GetValueFromNameValueList(&data, "NewRemoteHost");
	int_port = GetValueFromNameValueList(&data, "NewInternalPort");
	ext_port = GetValueFromNameValueList(&data, "NewExternalPort");
	protocol = GetValueFromNameValueList(&data, "NewProtocol");
	desc = GetValueFromNameValueList(&data, "NewPortMappingDescription");
	leaseduration_str = GetValueFromNameValueList(&data, "NewLeaseDuration");

	if (!int_port || !ext_port || !protocol || proto_atoi(protocol) < 0) {
		rc = UPNP_ERR_402_INVALID_ARGS;
		goto out;
	}
#ifndef UPNP_STRICT
	if (!any_port && (!int_ip || int_ip[0] == '\0'))
		int_ip = h->clientaddr_str;
#endif
	if (!int_ip || int_ip[0] == '\0') {
		rc = UPNP_ERR_402_INVALID_ARGS;
		goto out;
	}
	if (inet_pton(AF_INET, int_ip, &result_ip) <= 0) {
		struct hostent *hp = gethostbyname(int_ip);
		if (hp && hp->h_addrtype == AF_INET && hp->h_addr_list && hp->h_addr_list[0]) {
			memcpy(&result_ip, hp->h_addr_list[0], sizeof(result_ip));
			int_ip = inet_ntoa(result_ip);
		} else {
			syslog(LOG_ERR, "Failed to convert hostname '%s' to ip address", int_ip);
			rc = UPNP_ERR_402_INVALID_ARGS;
			goto out;
		}
	}
	if (GETFLAG(SECUREMODEMASK)) {
		if (h->clientaddr.s_addr != result_ip.s_addr) {
			syslog(LOG_INFO, "Client %s tried to redirect port to %s",
			       inet_ntoa(h->clientaddr), int_ip);
			rc = UPNP_ERR_606_ACTION_NOT_AUTHORIZED;
			goto out;
		}
	}
	if (r_host && r_host[0] != '\0' && strcmp(r_host, "*") != 0)
		snprintf(r->rhost, sizeof(r->rhost), "%s", r_host);

	ld = leaseduration_str ? atol(leaseduration_str) : 0;
	if (ld < 0)
		ld = 0;
	{
		unsigned short eport = (unsigned short)atoi(ext_port);
		unsigned short iport = (unsigned short)atoi(int_port);
		if (any_port) {
			if (strcmp(ext_port, "*") == 0)
				eport = 0;
			r->requested_eport = eport;
			if (eport == 0)
				eport = (unsigned short)(1024 + ((unsigned)(random() & 0x7fffffff) % (65536 - 1024)));
			if (iport == 0 || (!relay_is_numeric(ext_port) && strcmp(ext_port, "*") != 0)) {
				rc = UPNP_ERR_402_INVALID_ARGS;
				goto out;
			}
			if (ld == 0)
				ld = 604800;
		} else {
			r->requested_eport = eport;
			if (strcmp(ext_port, "*") == 0 || eport == 0) {
				rc = UPNP_ERR_716_WILDCARD_NOT_PERMITTED_IN_EXT_PORT;
				goto out;
			}
			if (ld == 0 || ld > 604800)
				ld = 604800;
		}
		r->eport = eport;
		r->iport = iport;
		r->lease = (unsigned int)ld;
		r->proto = proto_atoi(protocol);
		snprintf(r->proto_s, sizeof(r->proto_s), "%s", relay_proto_s(r->proto));
		snprintf(r->iaddr, sizeof(r->iaddr), "%s", int_ip);
		snprintf(r->desc, sizeof(r->desc), "%s", desc ? desc : "");
	}
out:
	ClearNameValueList(&data);
	return rc;
}

/* ---------------------------------------------------------------- port selection */

static int
candidate_usable(unsigned short eport, const char *iaddr, unsigned short iport,
                 const char *proto_s, int proto, const char *desc,
                 int use_mask, const uint32_t *allowed)
{
	char iaddr_old[32];
	unsigned short iport_old;
	unsigned int lease_old;
	struct in_addr addr;

	if (eport == 0)
		return 0;
	if (use_mask && !(allowed[eport / 32] & ((uint32_t)1U << (eport % 32))))
		return 0;
	if (inet_pton(AF_INET, iaddr, &addr) != 1)
		return 0;
	if (!check_upnp_rule_against_permissions(upnppermlist, (int)num_upnpperm,
	                                         eport, addr, iport, desc))
		return 0;
	if (pending_find_by_key(eport, proto))
		return 0;
	if (upnp_get_redirection_infos(eport, proto_s, &iport_old, iaddr_old, sizeof(iaddr_old),
	                               NULL, 0, NULL, 0, &lease_old) == 0) {
		/* already mapped: only usable for the same client (renewal) */
		if (strcmp(iaddr_old, iaddr) != 0)
			return 0;
	}
	return 1;
}

static unsigned short
relay_find_any_port(const char *iaddr, unsigned short iport, const char *proto_s,
                    int proto, const char *desc, unsigned short base,
                    unsigned short exclude)
{
	uint32_t allowed[65536 / 32];
	struct in_addr addr;
	int use_mask;
	unsigned short below, above;
	int steps = 0;

	if (inet_pton(AF_INET, iaddr, &addr) != 1)
		return 0;
	use_mask = get_permitted_ext_ports(allowed, upnppermlist, (int)num_upnpperm,
	                                   addr.s_addr, iport) >= 0;
	if (base == 0)
		base = (unsigned short)(1024 + ((unsigned)(random() & 0x7fffffff) % (65536 - 1024)));
	if (base != exclude && candidate_usable(base, iaddr, iport, proto_s, proto, desc, use_mask, allowed))
		return base;
	below = above = base;
	while (steps < 4096) {
		unsigned short e;
		if (below <= 1 && above == 65535)
			break;
		if (above == 65535 || (base > below && below > 1))
			e = --below;
		else
			e = ++above;
		steps++;
		if (e == 0 || e == exclude)
			continue;
		if (candidate_usable(e, iaddr, iport, proto_s, proto, desc, use_mask, allowed))
			return e;
	}
	return 0;
}

/* ---------------------------------------------------------------- completion handling */

static void
relay_udp_notify(struct relay_pending *p, int status)
{
	relay_udp_complete_cb cb = p->udp_cb;
	void *opaque = p->opaque;

	if (!cb)
		return;
	p->udp_cb = NULL;
	p->opaque = NULL;
	cb(&p->udp, status, opaque);
}

/* Phase 2: a NAT-PMP / PCP mapping has the same two-phase shape as SOAP: the
 * upstream call is already finished when we get here, so the local nft rule
 * and the lease are committed only after upstream success.
 *
 * upnp_redirect_internal() always appends a new redirect/filter rule.  The
 * native NAT-PMP/PCP path calls get_redirect_rule() first and removes an
 * existing mapping for the same (eport, proto, client, iport) before adding
 * the replacement.  Without the same step here, a client that uses UPnP and
 * NAT-PMP/PCP for the same tuple ends up with duplicate nft rules (the lease
 * file is later deduplicated by a UPnP renewal, which hides the problem from
 * the lease view but not from LuCI's nft-based get_status). */
static void
relay_udp_replace_existing(unsigned short eport, int proto,
                           const char *iaddr, unsigned short iport)
{
	char iaddr_old[INET6_ADDRSTRLEN];
	unsigned short iport_old;

	if (get_redirect_rule(ext_if_name, eport, proto,
	                      iaddr_old, sizeof(iaddr_old), &iport_old,
	                      NULL, 0, NULL, 0, NULL, 0, 0) == 0 &&
	    strcmp(iaddr_old, iaddr) == 0 && iport_old == iport) {
		syslog(LOG_INFO,
		       "upnp-relay: replacing existing %u/%s -> %s:%u before UDP commit",
		       (unsigned)eport, relay_proto_s(proto), iaddr, (unsigned)iport);
		(void)_upnp_delete_redir(eport, proto);
	}
}

static int
relay_handle_udp_result(struct relay_pending *p, const struct relay_result *res)
{
	const char *ps = relay_proto_s(p->proto);

	if (p->op == RELAY_OP_UDP_ADD) {
		int status = res->status;
		if (status == 0) {
			int r;
			relay_udp_replace_existing(p->eport, p->proto, p->iaddr, p->iport);
			r = upnp_redirect_internal(NULL, p->eport, p->iaddr, p->iport,
			                           p->proto, p->desc,
			                           upnp_time() + (time_t)p->lease);
			if (r == 0) {
				registry_add(p->eport, p->proto, p->iaddr, p->iport, p->lease,
				             upnp_time() + (time_t)p->lease);
				syslog(LOG_INFO, "upnp-relay: udp add %u/%s -> %s:%u committed (lease %u, origin %d)",
				       (unsigned)p->eport, ps, p->iaddr, (unsigned)p->iport,
				       p->lease, p->origin);
			} else {
				worker_submit(RELAY_TASK_DELETE, p->eport, p->proto, 0, NULL);
				status = 501;
				relay_log_rl("udp_commit_fail", 10, LOG_WARNING,
				             "upnp-relay: local UDP commit failed (%d) for %u/%s; upstream rolled back",
				             r, (unsigned)p->eport, ps);
			}
		}
		relay_udp_notify(p, status);
		return 0;
	}

	/* RELAY_OP_UDP_DELETE */
	if (res->status == 0) {
		(void)_upnp_delete_redir(p->eport, p->proto);
		registry_remove(p->eport, p->proto);
		syslog(LOG_INFO, "upnp-relay: udp delete %u/%s committed (origin %d)",
		       (unsigned)p->eport, ps, p->origin);
	} else {
		relay_log_rl("udp_up_del_err", 10, LOG_WARNING,
		             "upnp-relay: upstream delete %u/%s failed for UDP origin %d: %d",
		             (unsigned)p->eport, ps, p->origin, res->status);
	}
	relay_udp_notify(p, res->status);
	return 0;
}

static int
relay_handle_pending_result(struct relay_pending *p, const struct relay_result *res)
{
	const char *ps = relay_proto_s(p->proto);

	if (p->op == RELAY_OP_UDP_ADD || p->op == RELAY_OP_UDP_DELETE)
		return relay_handle_udp_result(p, res);

	if (p->op == RELAY_OP_ADD) {
		if (res->status == 0) {
			int r = upnp_redirect(p->rhost[0] ? p->rhost : NULL, p->eport, p->iaddr, p->iport,
			                      ps, p->desc, p->lease);
			if (r == 0) {
				registry_add(p->eport, p->proto, p->iaddr, p->iport, p->lease,
				             upnp_time() + (time_t)p->lease);
				syslog(LOG_INFO, "upnp-relay: %s %u/%s -> %s:%u committed (lease %u)",
				       p->action, (unsigned)p->eport, ps, p->iaddr, (unsigned)p->iport, p->lease);
				if (p->http)
					relay_respond_add_ok(p->http, p->action, p->ns, p->any_port, p->eport);
			} else {
				/* local commit failed (after upstream success): roll back upstream, best effort */
				worker_submit(RELAY_TASK_DELETE, p->eport, p->proto, 0, NULL);
				relay_log_rl("commit_fail", 10, LOG_WARNING,
				             "upnp-relay: local commit failed (%d) for %u/%s; upstream rolled back",
				             r, (unsigned)p->eport, ps);
				if (p->http) {
					if (r == -2)
						SoapError(p->http, UPNP_ERR_718_CONFLICT_IN_MAPPING_ENTRY);
					else if (r == -3)
						SoapError(p->http, UPNP_ERR_606_ACTION_NOT_AUTHORIZED);
					else
						SoapError(p->http, UPNP_ERR_501_ACTION_FAILED);
				}
			}
		} else if (res->status == 718 && p->any_port && p->attempts < 32) {
			unsigned short next = relay_find_any_port(p->iaddr, p->iport, ps, p->proto,
			                                          p->desc, p->requested_eport, p->eport);
			if (next) {
				unsigned long id;
				p->eport = next;
				p->attempts++;
				id = worker_submit(RELAY_TASK_ADD, p->eport, p->proto, p->lease, p->desc);
				if (id) {
					p->task_id = id;
					return 1; /* keep pending, wait for next attempt */
				}
			}
			if (p->http)
				SoapError(p->http, UPNP_ERR_718_CONFLICT_IN_MAPPING_ENTRY);
		} else {
			int soap = UPNP_ERR_501_ACTION_FAILED;
			if (res->status == 718 || res->status == 729)
				soap = UPNP_ERR_718_CONFLICT_IN_MAPPING_ENTRY;
			else if (res->status == 606 || res->status == 401)
				soap = UPNP_ERR_606_ACTION_NOT_AUTHORIZED;
			if (res->status == UPSTREAM_TIMEOUT)
				relay_log_rl("up_add_timeout", 10, LOG_WARNING,
				             "upnp-relay: upstream_timeout on AddPortMapping %u/%s",
				             (unsigned)p->eport, ps);
			else
				relay_log_rl("up_add_err", 10, LOG_WARNING,
				             "upnp-relay: upstream AddPortMapping %u/%s failed: %d %s",
				             (unsigned)p->eport, ps, res->status, res->err);
			if (p->http)
				SoapError(p->http, soap);
		}
	} else { /* RELAY_OP_DELETE */
		if (p->http) {
			int r = upnp_delete_redirection(p->eport, ps);
			if (r == 0) {
				registry_remove(p->eport, p->proto);
				relay_respond_delete_ok(p->http, p->action, p->ns);
			} else {
				relay_log_rl("del_local_fail", 10, LOG_WARNING,
				             "upnp-relay: local delete failed for %u/%s", (unsigned)p->eport, ps);
				SoapError(p->http, UPNP_ERR_501_ACTION_FAILED);
			}
		}
		if (res->status != 0)
			relay_log_rl("up_del_err", 10, LOG_WARNING,
			             "upnp-relay: upstream DeletePortMapping %u/%s failed: %d %s",
			             (unsigned)p->eport, ps, res->status, res->err);
	}
	return 0;
}

static void
relay_process_completions(void)
{
	struct relay_result res;
	while (worker_take_result(&res)) {
		struct relay_pending *p;
		if (res.op == RELAY_TASK_GET_EXT_IP) {
			public_ip_on_result(res.status == 0, res.ext_ip, res.err);
			continue;
		}
		p = pending_find_by_task(res.id);
		if (!p)
			continue;
		if (!relay_handle_pending_result(p, &res))
			pending_unlink(p);
	}
}

/* ---------------------------------------------------------------- SOAP entry points */

void
relay_soap_add_mapping(struct upnphttp *h, const char *action, const char *ns, int any_port)
{
	struct add_parse r;
	struct relay_pending *p;
	unsigned long id;
	int rc;
	char iaddr_old[32];
	unsigned short iport_old;
	unsigned int lease_old;
	struct in_addr addr;

	rc = relay_parse_add(h, any_port, &r);
	if (rc != 0) {
		SoapError(h, rc);
		return;
	}
	if (inet_pton(AF_INET, r.iaddr, &addr) != 1) {
		SoapError(h, UPNP_ERR_402_INVALID_ARGS);
		return;
	}

	if (any_port) {
		unsigned short chosen = relay_find_any_port(r.iaddr, r.iport, r.proto_s, r.proto,
		                                            r.desc, r.requested_eport, 0);
		if (!chosen) {
			SoapError(h, UPNP_ERR_728_NO_PORT_MAPS_AVAILABLE);
			return;
		}
		r.eport = chosen;
	} else {
		if (!check_upnp_rule_against_permissions(upnppermlist, (int)num_upnpperm,
		                                         r.eport, addr, r.iport, r.desc)) {
			SoapError(h, UPNP_ERR_606_ACTION_NOT_AUTHORIZED);
			return;
		}
		if (pending_find_by_key(r.eport, r.proto)) {
			SoapError(h, UPNP_ERR_718_CONFLICT_IN_MAPPING_ENTRY);
			return;
		}
		if (upnp_get_redirection_infos(r.eport, r.proto_s, &iport_old, iaddr_old,
		                               sizeof(iaddr_old), NULL, 0, NULL, 0, &lease_old) == 0) {
			if (strcmp(iaddr_old, r.iaddr) != 0) {
				SoapError(h, UPNP_ERR_718_CONFLICT_IN_MAPPING_ENTRY);
				return;
			}
			/* same internal client: renewal of an existing mapping */
		}
	}

	p = pending_new();
	if (!p) {
		SoapError(h, UPNP_ERR_501_ACTION_FAILED);
		return;
	}
	p->op = RELAY_OP_ADD;
	p->eport = r.eport;
	p->requested_eport = r.requested_eport;
	p->proto = r.proto;
	snprintf(p->rhost, sizeof(p->rhost), "%s", r.rhost);
	snprintf(p->iaddr, sizeof(p->iaddr), "%s", r.iaddr);
	p->iport = r.iport;
	p->lease = r.lease;
	snprintf(p->desc, sizeof(p->desc), "%s", r.desc);
	p->any_port = any_port;
	p->attempts = 0;
	snprintf(p->action, sizeof(p->action), "%s", action ? action : "AddPortMapping");
	snprintf(p->ns, sizeof(p->ns), "%s", ns ? ns : "");
	p->http = h;
	p->deadline = upnp_time() + (time_t)((relay_cfg.upstream_timeout_ms * 3) / 1000 + 5);
	id = worker_submit(RELAY_TASK_ADD, p->eport, p->proto, p->lease, p->desc);
	if (!id) {
		pending_unlink(p);
		relay_log_rl("submit_fail", 30, LOG_WARNING,
		             "upnp-relay: failed to submit upstream AddPortMapping task");
		SoapError(h, UPNP_ERR_501_ACTION_FAILED);
		return;
	}
	p->task_id = id;
	h->state = EWaitingForUpstream;
	syslog(LOG_INFO, "upnp-relay: %s %u/%s -> %s:%u lease=%u pending",
	       p->action, (unsigned)p->eport, r.proto_s, p->iaddr, (unsigned)p->iport, p->lease);
}

void
relay_soap_delete_mapping(struct upnphttp *h, const char *action, const char *ns)
{
	struct NameValueParserData data;
	const char *ext_port, *protocol;
	unsigned short eport;
	int proto, rc = 0;
	char proto_s[8];
	char int_ip[32];
	unsigned short iport;
	unsigned int lease;
	struct relay_pending *p;
	unsigned long id;

	ParseNameValue(h->req_buf + h->req_contentoff, h->req_contentlen, &data);
	ext_port = GetValueFromNameValueList(&data, "NewExternalPort");
	protocol = GetValueFromNameValueList(&data, "NewProtocol");
	if (!ext_port || !protocol) {
		rc = UPNP_ERR_402_INVALID_ARGS;
		goto out;
	}
	eport = (unsigned short)atoi(ext_port);
	if (eport == 0) {
		rc = UPNP_ERR_402_INVALID_ARGS;
		goto out;
	}
	proto = proto_atoi(protocol);
	if (proto < 0) {
		rc = UPNP_ERR_714_NO_SUCH_ENTRY_IN_ARRAY;
		goto out;
	}
	snprintf(proto_s, sizeof(proto_s), "%s", relay_proto_s(proto));
	if (upnp_get_redirection_infos(eport, proto_s, &iport, int_ip, sizeof(int_ip),
	                               NULL, 0, NULL, 0, &lease) < 0) {
		rc = UPNP_ERR_714_NO_SUCH_ENTRY_IN_ARRAY;
		goto out;
	}
	if (GETFLAG(SECUREMODEMASK)) {
		struct in_addr int_ip_addr;
		struct lan_addr_s *la;
		int local_admin = 0;
		/* Requests originating from one of the router's own addresses (e.g. the
		 * LuCI delete_rule SOAP call) are trusted for deletions. */
		LIST_FOREACH(la, &lan_addrs, list) {
			if (la->addr.s_addr == h->clientaddr.s_addr) {
				local_admin = 1;
				break;
			}
		}
		if (!local_admin && inet_pton(AF_INET, int_ip, &int_ip_addr) > 0 &&
		    h->clientaddr.s_addr != int_ip_addr.s_addr) {
			rc = UPNP_ERR_606_ACTION_NOT_AUTHORIZED;
			goto out;
		}
	}
	if (pending_find_by_key(eport, proto)) {
		rc = UPNP_ERR_714_NO_SUCH_ENTRY_IN_ARRAY;
		goto out;
	}
	p = pending_new();
	if (!p) {
		rc = UPNP_ERR_501_ACTION_FAILED;
		goto out;
	}
	p->op = RELAY_OP_DELETE;
	p->eport = eport;
	p->proto = proto;
	snprintf(p->action, sizeof(p->action), "%s", action ? action : "DeletePortMapping");
	snprintf(p->ns, sizeof(p->ns), "%s", ns ? ns : "");
	p->http = h;
	p->deadline = upnp_time() + (time_t)((relay_cfg.upstream_timeout_ms * 3) / 1000 + 5);
	id = worker_submit(RELAY_TASK_DELETE, eport, proto, 0, NULL);
	if (!id) {
		pending_unlink(p);
		rc = UPNP_ERR_501_ACTION_FAILED;
		goto out;
	}
	p->task_id = id;
	h->state = EWaitingForUpstream;
	syslog(LOG_INFO, "upnp-relay: %s %u/%s pending", p->action, (unsigned)eport, proto_s);
out:
	ClearNameValueList(&data);
	if (rc != 0)
		SoapError(h, rc);
}

/* ---------------------------------------------------------------- Phase 2 UDP API */

int
relay_udp_add(const struct relay_udp_ctx *ctx, int origin,
              unsigned short eport, int proto, const char *iaddr,
              unsigned short iport, unsigned int lifetime,
              const char *desc, int pfailure,
              relay_udp_complete_cb cb, void *opaque)
{
	struct relay_pending *p;
	unsigned long id;

	if (!g_initialized || !ctx || !iaddr || !cb)
		return 0;
	p = pending_new();
	if (!p)
		return 0;
	p->op = RELAY_OP_UDP_ADD;
	p->origin = origin;
	p->eport = eport;
	p->proto = proto;
	snprintf(p->iaddr, sizeof(p->iaddr), "%s", iaddr);
	p->iport = iport;
	p->lease = lifetime;
	snprintf(p->desc, sizeof(p->desc), "%s", desc ? desc : "");
	p->pfailure = pfailure ? 1 : 0;
	p->udp = *ctx;
	p->udp_cb = cb;
	p->opaque = opaque;
	p->deadline = upnp_time() + (time_t)((relay_cfg.upstream_timeout_ms * 3) / 1000 + 5);
	id = worker_submit(RELAY_TASK_ADD, eport, proto, lifetime, p->desc);
	if (!id) {
		pending_unlink(p);
		return 0;
	}
	p->task_id = id;
	syslog(LOG_INFO, "upnp-relay: udp add %u/%s -> %s:%u lease=%u origin=%d pending",
	       (unsigned)eport, relay_proto_s(proto), iaddr, (unsigned)iport, lifetime, origin);
	return 1;
}

int
relay_udp_delete(const struct relay_udp_ctx *ctx, int origin,
                 unsigned short eport, int proto,
                 relay_udp_complete_cb cb, void *opaque)
{
	struct relay_pending *p;
	unsigned long id;

	if (!g_initialized || !ctx || !cb)
		return 0;
	p = pending_new();
	if (!p)
		return 0;
	p->op = RELAY_OP_UDP_DELETE;
	p->origin = origin;
	p->eport = eport;
	p->proto = proto;
	p->udp = *ctx;
	p->udp_cb = cb;
	p->opaque = opaque;
	p->deadline = upnp_time() + (time_t)((relay_cfg.upstream_timeout_ms * 3) / 1000 + 5);
	id = worker_submit(RELAY_TASK_DELETE, eport, proto, 0, NULL);
	if (!id) {
		pending_unlink(p);
		return 0;
	}
	p->task_id = id;
	syslog(LOG_INFO, "upnp-relay: udp delete %u/%s origin=%d pending",
	       (unsigned)eport, relay_proto_s(proto), origin);
	return 1;
}

/* ---------------------------------------------------------------- tick / timeouts */

void
relay_tick(time_t now)
{
	struct relay_pending *p, *n;
	int i;

	if (!g_initialized)
		return;
	relay_process_completions();

	/* fallback deadline for pending requests */
	p = pending_first();
	while (p) {
		n = pending_next(p);
		if (p->deadline && now >= p->deadline) {
			relay_log_rl("pending_to", 10, LOG_WARNING,
			             "upnp-relay: pending operation timed out (%s %u/%s)",
			             p->action, (unsigned)p->eport, relay_proto_s(p->proto));
			if (p->http)
				SoapError(p->http, UPNP_ERR_501_ACTION_FAILED);
			relay_udp_notify(p, UPSTREAM_TIMEOUT);
			pending_unlink(p);
		}
		p = n;
	}

	/* expired mappings: dispatch upstream delete; local rules/lease file are
	 * removed by miniupnpd's own expiry cleaner (nextruletoclean_timestamp). */
	i = 0;
	while (i < registry_count()) {
		struct relay_entry *e = registry_at(i);
		if (e && e->expires_at && now >= e->expires_at) {
			unsigned short eport = e->eport;
			int proto = e->proto;
			struct relay_pending *dp;
			unsigned long id;
			registry_remove(eport, proto);
			dp = pending_new();
			if (!dp)
				continue;
			dp->op = RELAY_OP_DELETE;
			dp->eport = eport;
			dp->proto = proto;
			dp->http = NULL;
			dp->deadline = now + (time_t)(relay_cfg.upstream_timeout_ms / 1000 + 5);
			id = worker_submit(RELAY_TASK_DELETE, eport, proto, 0, NULL);
			if (id) {
				dp->task_id = id;
				relay_log_rl("expire_del", 5, LOG_INFO,
				             "upnp-relay: mapping %u/%s expired, deleting upstream",
				             (unsigned)eport, relay_proto_s(proto));
			} else {
				pending_unlink(dp);
			}
		} else {
			i++;
		}
	}
	public_ip_tick(now);
}

int
relay_next_timeout_ms(void)
{
	time_t now = upnp_time();
	long best = -1;
	struct relay_pending *p;
	int i, due;

	if (!g_initialized)
		return -1;
	for (p = pending_first(); p; p = pending_next(p)) {
		long s = (long)(p->deadline - now);
		long ms;
		if (!p->deadline)
			continue;
		if (s < 0)
			s = 0;
		ms = s * 1000;
		if (best < 0 || ms < best)
			best = ms;
	}
	for (i = 0; i < registry_count(); i++) {
		struct relay_entry *e = registry_at(i);
		if (e && e->expires_at) {
			long s = (long)(e->expires_at - now);
			long ms;
			if (s < 0)
				s = 0;
			ms = s * 1000;
			if (best < 0 || ms < best)
				best = ms;
		}
	}
	due = public_ip_next_due(now);
	if (due >= 0) {
		long ms = (long)due * 1000;
		if (best < 0 || ms < best)
			best = ms;
	}
	if (best < 0)
		return -1;
	if (best > 3600000L)
		best = 3600000L;
	return (int)best;
}

/* ---------------------------------------------------------------- lifecycle */

static void
relay_flush_chains(void)
{
	static const char *const chains[] = { "upnp_forward", "upnp_prerouting", "upnp_postrouting" };
	int i;
	for (i = 0; i < 3; i++) {
		char cmd[192];
		snprintf(cmd, sizeof(cmd), "nft flush chain inet fw4 %s >/dev/null 2>&1", chains[i]);
		if (system(cmd) != 0) {
			relay_log_rl("flush_fail", 60, LOG_WARNING,
			             "upnp-relay: failed to flush chain %s", chains[i]);
		}
	}
}

/* After flushing our chains there are no active mappings; drop stale lease
 * records so they cannot pile up or be shown after a restart. */
static void
relay_clear_lease_file(void)
{
	if (lease_file && lease_file[0])
		(void)truncate(lease_file, 0);
}

int
relay_init(void)
{
	relay_sanitize_config();
	syslog(LOG_NOTICE, "upnp-relay: features=upnp-relay runtime: cascade=%d public_ip=%d",
	       relay_cfg.cascade, relay_cfg.public_ip);
	if (!relay_cfg.cascade) {
		syslog(LOG_NOTICE, "upnp-relay: cascade disabled (native local behaviour)");
		return 0;
	}
	registry_clear();
	pending_init();
	public_ip_reset();
	upstream_reset();
	if (worker_init(relay_cfg.workers) < 0)
		return -1;
	/* clear stale rules of the three fw4 chains we own */
	relay_flush_chains();
	relay_clear_lease_file();
	if (relay_cfg.public_ip)
		public_ip_init();
	g_initialized = 1;
	syslog(LOG_NOTICE, "upnp-relay: started (workers=%d timeout=%dms discovery=%dms)",
	       relay_cfg.workers, relay_cfg.upstream_timeout_ms, relay_cfg.upstream_discovery_ms);
	return 0;
}

void
relay_shutdown(void)
{
	unsigned long long deadline;
	int n;

	if (!g_initialized)
		return;
	syslog(LOG_NOTICE, "upnp-relay: shutting down");
	/* delete upstream mappings of remaining active entries in parallel */
	pending_free_all();
	n = registry_count();
	if (n > 0 && worker_running()) {
		int i;
		for (i = 0; i < n; i++) {
			struct relay_entry *e = registry_at(i);
			if (e)
				worker_submit(RELAY_TASK_DELETE, e->eport, e->proto, 0, NULL);
		}
		deadline = relay_monotonic_ms() + (unsigned long long)relay_cfg.shutdown_timeout_ms;
		while (n > 0 && relay_monotonic_ms() < deadline) {
			struct relay_result res;
			if (worker_take_result(&res)) {
				if (res.op == RELAY_TASK_DELETE && n > 0)
					n--;
			} else {
				usleep(5000);
			}
		}
		if (n > 0)
			relay_log_rl("shutdown_to", 10, LOG_WARNING,
			             "upnp-relay: shutdown budget reached with %d upstream deletions pending", n);
	}
	relay_flush_chains();
	relay_clear_lease_file();
	worker_stop();
	registry_clear();
	public_ip_reset();
	g_initialized = 0;
}

int
relay_event_fd(void)
{
	return g_initialized ? worker_event_fd() : -1;
}

void
relay_handle_eventfd(void)
{
	int fd = worker_event_fd();
	if (fd >= 0) {
		uint64_t v;
		ssize_t r = read(fd, &v, sizeof(v));
		(void)r;
	}
	relay_process_completions();
}
