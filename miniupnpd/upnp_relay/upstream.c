#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "getifaddr.h"
#include "upnpglobalvars.h"
#include "upnpreplyparse.h"
#include "upnp_relay/relay.h"
#include "upnp_relay/upstream.h"
#include "upnp_relay/http_client.h"
#include "upnp_relay/util.h"

#define SSDP_ADDR "239.255.255.250"
#define SSDP_PORT 1900

struct igd_info {
	int valid;
	char host[64];
	unsigned short port;
	char path[192];
	char service_type[96];
	char location[256];
	char friendly_name[96];
	char wan_ip[46];
	time_t discovered_at;
};

static struct igd_info g_igd;
static time_t g_last_fail = 0;
static char g_last_err[96];
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;

void
upstream_reset(void)
{
	pthread_mutex_lock(&g_mutex);
	g_igd.valid = 0;
	g_igd.discovered_at = 0;
	pthread_mutex_unlock(&g_mutex);
}

static const char *
proto_str(int proto)
{
	return proto == 17 ? "UDP" : "TCP";
}

static int
get_wan_ip(char *buf, size_t len)
{
	struct in_addr addr;
	buf[0] = '\0';
	if (!ext_if_name)
		return -1;
	if (getifaddr(ext_if_name, buf, (int)len, &addr, NULL) < 0) {
		buf[0] = '\0';
		return -1;
	}
	return 0;
}

/* read default gateway from /proc/net/route */
static int
get_default_gateway(char *out, size_t outlen)
{
	FILE *f = fopen("/proc/net/route", "r");
	char line[256];
	if (!f)
		return -1;
	if (!fgets(line, sizeof(line), f)) {
		fclose(f);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		char iface[32];
		unsigned long dest = 0, gw = 0, flags = 0;
		if (sscanf(line, "%31s %lx %lx %lx", iface, &dest, &gw, &flags) == 4) {
			if (dest == 0 && (flags & 0x2) && gw != 0) {
				struct in_addr a;
				a.s_addr = (uint32_t)gw;
				if (!inet_ntop(AF_INET, &a, out, (socklen_t)outlen))
					out[0] = '\0';
				fclose(f);
				return out[0] ? 0 : -1;
			}
		}
	}
	fclose(f);
	return -1;
}

static int
ssdp_collect(const char *src_ip, const char *dst_ip, unsigned short dst_port,
             int window_ms, char *location, size_t loclen)
{
	int s;
	unsigned char ttl = 2;
	struct in_addr iface;
	unsigned long long deadline;
	static const char msearch1[] =
		"M-SEARCH * HTTP/1.1\r\n"
		"HOST: " SSDP_ADDR ":1900\r\n"
		"MAN: \"ssdp:discover\"\r\n"
		"MX: 1\r\n"
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
		"\r\n";
	static const char msearch2[] =
		"M-SEARCH * HTTP/1.1\r\n"
		"HOST: " SSDP_ADDR ":1900\r\n"
		"MAN: \"ssdp:discover\"\r\n"
		"MX: 1\r\n"
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n"
		"\r\n";

	if (inet_pton(AF_INET, src_ip, &iface) != 1)
		return -1;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return -1;
	{
		struct sockaddr_in bindaddr;
		memset(&bindaddr, 0, sizeof(bindaddr));
		bindaddr.sin_family = AF_INET;
		bindaddr.sin_port = 0;
		bindaddr.sin_addr = iface;
		if (bind(s, (struct sockaddr *)&bindaddr, sizeof(bindaddr)) < 0) {
			bindaddr.sin_addr.s_addr = htonl(INADDR_ANY);
			if (bind(s, (struct sockaddr *)&bindaddr, sizeof(bindaddr)) < 0) {
				close(s);
				return -1;
			}
		}
	}
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &iface, sizeof(iface));
	{
		struct sockaddr_in dst;
		memset(&dst, 0, sizeof(dst));
		dst.sin_family = AF_INET;
		dst.sin_port = htons(dst_port);
		inet_pton(AF_INET, dst_ip, &dst.sin_addr);
		sendto(s, msearch1, sizeof(msearch1) - 1, 0, (struct sockaddr *)&dst, sizeof(dst));
		sendto(s, msearch2, sizeof(msearch2) - 1, 0, (struct sockaddr *)&dst, sizeof(dst));
	}

	deadline = relay_monotonic_ms() + (unsigned long long)(window_ms > 0 ? window_ms : 1);
	location[0] = '\0';
	for (;;) {
		struct pollfd pfd;
		unsigned long long now = relay_monotonic_ms();
		int rem, r;
		char buf[2048];
		ssize_t n;
		if (now >= deadline)
			break;
		rem = (int)(deadline - now);
		pfd.fd = s;
		pfd.events = POLLIN;
		pfd.revents = 0;
		r = poll(&pfd, 1, rem);
		if (r <= 0)
			break;
		n = recv(s, buf, sizeof(buf) - 1, 0);
		if (n <= 0)
			continue;
		buf[n] = '\0';
		{
			char *p = buf;
			while (p && *p) {
				char *eol = strstr(p, "\r\n");
				if (eol)
					*eol = '\0';
				if (strncasecmp(p, "LOCATION:", 9) == 0) {
					char *v = p + 9;
					size_t l;
					while (*v == ' ' || *v == '\t')
						v++;
					l = strlen(v);
					while (l > 0 && (v[l-1] == '\r' || v[l-1] == ' ' || v[l-1] == '\t'))
						v[--l] = '\0';
					if (strncasecmp(v, "http://", 7) == 0) {
						snprintf(location, loclen, "%s", v);
						close(s);
						return 0;
					}
				}
				if (!eol)
					break;
				p = eol + 2;
			}
		}
	}
	close(s);
	return location[0] ? 0 : -1;
}

static void
parse_location(const char *location, char *host, size_t hostlen,
               unsigned short *port, char *path, size_t pathlen)
{
	const char *p = location;
	const char *slash;
	*port = 80;
	path[0] = '/';
	path[1] = '\0';
	host[0] = '\0';
	if (strncasecmp(p, "http://", 7) == 0)
		p += 7;
	slash = strchr(p, '/');
	if (slash) {
		size_t hl = (size_t)(slash - p);
		if (hl >= hostlen)
			hl = hostlen - 1;
		memcpy(host, p, hl);
		host[hl] = '\0';
		snprintf(path, pathlen, "%s", slash);
	} else {
		snprintf(host, hostlen, "%s", p);
	}
	{
		char *colon = strchr(host, ':');
		if (colon) {
			*colon = '\0';
			*port = (unsigned short)atoi(colon + 1);
		}
	}
}

static int
http_get(const char *src_ip, const char *host, unsigned short port, const char *path,
         char **body, size_t *bodylen, char *err, size_t errlen)
{
	char req[512];
	int reqlen, status = 0, r;
	reqlen = snprintf(req, sizeof(req),
	                  "GET %s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\n"
	                  "User-Agent: Linux/6.6 UPnP/1.1 UPnP-Relay/0.1\r\n\r\n",
	                  path, host, (unsigned)port);
	r = http_client_request(src_ip, host, port, req, (size_t)reqlen,
	                        relay_cfg.upstream_timeout_ms, &status, body, bodylen);
	if (r != HTTPC_OK) {
		snprintf(err, errlen, r == HTTPC_TIMEOUT ? "http timeout" : "http error");
		return r == HTTPC_TIMEOUT ? UPSTREAM_TIMEOUT : UPSTREAM_UNREACHABLE;
	}
	if (status != 200) {
		free(*body);
		*body = NULL;
		snprintf(err, errlen, "http status %d", status);
		return UPSTREAM_PROTOCOL;
	}
	return 0;
}

static int
xml_find_tag(const char *start, const char *tag, char *out, size_t outlen)
{
	char open[48], close[48];
	const char *s, *e;
	size_t l;
	snprintf(open, sizeof(open), "<%s>", tag);
	snprintf(close, sizeof(close), "</%s>", tag);
	s = strstr(start, open);
	if (!s)
		return -1;
	s += strlen(open);
	e = strstr(s, close);
	if (!e)
		return -1;
	l = (size_t)(e - s);
	if (l >= outlen)
		l = outlen - 1;
	memcpy(out, s, l);
	out[l] = '\0';
	return 0;
}

static const char *const k_service_types[] = {
	"urn:schemas-upnp-org:service:WANIPConnection:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
	"urn:schemas-upnp-org:service:WANPPPConnection:1",
	NULL
};

static int
parse_root_desc(const char *location, const char *xml, struct igd_info *out)
{
	char host[64], path[192];
	unsigned short port;
	char ctrl[192];
	char svc[96];
	int i;

	parse_location(location, host, sizeof(host), &port, path, sizeof(path));
	out->service_type[0] = '\0';
	out->valid = 0;

	for (i = 0; k_service_types[i]; i++) {
		const char *p = strstr(xml, k_service_types[i]);
		const char *after;
		if (!p)
			continue;
		after = strstr(p, "</serviceType>");
		if (!after)
			after = p;
		if (xml_find_tag(after, "controlURL", ctrl, sizeof(ctrl)) != 0)
			continue;
		{
			char *c = ctrl;
			size_t l;
			while (*c == ' ' || *c == '\t' || *c == '\r' || *c == '\n')
				c++;
			if (c != ctrl)
				memmove(ctrl, c, strlen(c) + 1);
			l = strlen(ctrl);
			while (l > 0 && (ctrl[l-1] == ' ' || ctrl[l-1] == '\t' || ctrl[l-1] == '\r' || ctrl[l-1] == '\n'))
				ctrl[--l] = '\0';
		}
		if (ctrl[0] == '\0')
			continue;
		snprintf(svc, sizeof(svc), "%s", k_service_types[i]);

		if (strncasecmp(ctrl, "http://", 7) == 0) {
			parse_location(ctrl, out->host, sizeof(out->host), &out->port, out->path, sizeof(out->path));
		} else if (ctrl[0] == '/') {
			snprintf(out->host, sizeof(out->host), "%s", host);
			out->port = port;
			snprintf(out->path, sizeof(out->path), "%s", ctrl);
		} else {
			char base[192];
			char *lastslash;
			snprintf(base, sizeof(base), "%s", path);
			lastslash = strrchr(base, '/');
			if (lastslash)
				lastslash[1] = '\0';
			else
				snprintf(base, sizeof(base), "/");
			snprintf(out->host, sizeof(out->host), "%s", host);
			out->port = port;
			snprintf(out->path, sizeof(out->path), "%s%s", base, ctrl);
		}
		snprintf(out->service_type, sizeof(out->service_type), "%s", svc);
		snprintf(out->location, sizeof(out->location), "%s", location);
		if (xml_find_tag(xml, "friendlyName", out->friendly_name, sizeof(out->friendly_name)) != 0)
			out->friendly_name[0] = '\0';
		out->valid = 1;
		return 0;
	}
	return -1;
}

static int
discover_locked(char *err, size_t errlen)
{
	char wan_ip[46];
	char location[256] = "";
	char *body = NULL;
	size_t bodylen = 0;
	int r;

	if (get_wan_ip(wan_ip, sizeof(wan_ip)) < 0) {
		snprintf(err, errlen, "no wan ip for %s", ext_if_name ? ext_if_name : "(null)");
		return UPSTREAM_UNREACHABLE;
	}
	if (ssdp_collect(wan_ip, SSDP_ADDR, SSDP_PORT, relay_cfg.upstream_discovery_ms,
	                 location, sizeof(location)) != 0) {
		char gw[46];
		if (get_default_gateway(gw, sizeof(gw)) == 0 && strcmp(gw, wan_ip) != 0) {
			ssdp_collect(wan_ip, gw, SSDP_PORT, relay_cfg.upstream_discovery_ms,
			             location, sizeof(location));
		}
	}
	if (location[0] == '\0') {
		snprintf(err, errlen, "no SSDP response");
		return UPSTREAM_UNREACHABLE;
	}
	{
		struct igd_info tmp;
		char host[64], path[192];
		unsigned short port;
		memset(&tmp, 0, sizeof(tmp));
		parse_location(location, host, sizeof(host), &port, path, sizeof(path));
		r = http_get(wan_ip, host, port, path, &body, &bodylen, err, errlen);
		if (r != 0)
			return r;
		if (parse_root_desc(location, body, &tmp) != 0) {
			free(body);
			snprintf(err, errlen, "no WANIPConnection service in rootDesc");
			return UPSTREAM_PROTOCOL;
		}
		free(body);
		snprintf(tmp.wan_ip, sizeof(tmp.wan_ip), "%s", wan_ip);
		tmp.discovered_at = time(NULL);
		g_igd = tmp;
		syslog(LOG_INFO, "upnp-relay: upstream IGD %s at %s:%u (%s)",
		       tmp.friendly_name, tmp.host, (unsigned)tmp.port, tmp.service_type);
	}
	return 0;
}

static int
ensure_igd_locked(char *err, size_t errlen)
{
	time_t now = time(NULL);
	if (g_igd.valid && (now - g_igd.discovered_at) < relay_cfg.upstream_cache_ttl_s)
		return 0;
	if (!g_igd.valid && g_last_fail && (now - g_last_fail) < 5) {
		snprintf(err, errlen, "upstream unreachable (%s)", g_last_err);
		return UPSTREAM_UNREACHABLE;
	}
	if (discover_locked(err, errlen) != 0) {
		g_igd.valid = 0;
		g_last_fail = time(NULL);
		snprintf(g_last_err, sizeof(g_last_err), "%s", err);
		return UPSTREAM_UNREACHABLE;
	}
	g_last_fail = 0;
	g_last_err[0] = '\0';
	return 0;
}

/* execute one SOAP action against the cached IGD; caller holds g_mutex and
 * ensured g_igd. returns 0 on HTTP 200 (body returned), >0 UPnP error code, <0 transport. */
static int
soap_exec_locked(const char *action, const char *args,
                 char **resp_out, size_t *resp_len_out,
                 char *err, size_t errlen)
{
	char *body = NULL;
	size_t bodylen = 0;
	char *req = NULL;
	size_t reqcap;
	int reqlen;
	int status = 0;
	int r;
	char hdr[96];
	char soapbody[2048];
	int blen;

	*resp_out = NULL;
	*resp_len_out = 0;

	blen = snprintf(soapbody, sizeof(soapbody),
	                "<?xml version=\"1.0\"?>\r\n"
	                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
	                "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
	                "<s:Body><u:%s xmlns:u=\"%s\">%s</u:%s></s:Body></s:Envelope>",
	                action, g_igd.service_type, args, action);
	if (blen <= 0 || blen >= (int)sizeof(soapbody)) {
		snprintf(err, errlen, "soap body too long");
		return UPSTREAM_PROTOCOL;
	}
	snprintf(hdr, sizeof(hdr), "%s:%u", g_igd.host, (unsigned)g_igd.port);
	reqcap = (size_t)blen + 1024;
	req = malloc(reqcap);
	if (!req) {
		snprintf(err, errlen, "oom");
		return UPSTREAM_UNREACHABLE;
	}
	reqlen = snprintf(req, reqcap,
	                  "POST %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
	                  "Content-Type: text/xml; charset=\"utf-8\"\r\n"
	                  "SOAPAction: \"%s#%s\"\r\n"
	                  "User-Agent: Linux/6.6 UPnP/1.1 UPnP-Relay/0.1\r\n"
	                  "Content-Length: %d\r\n\r\n%s",
	                  g_igd.path, hdr, g_igd.service_type, action, blen, soapbody);
	r = http_client_request(g_igd.wan_ip, g_igd.host, g_igd.port, req, (size_t)reqlen,
	                        relay_cfg.upstream_timeout_ms, &status, &body, &bodylen);
	free(req);
	if (r != HTTPC_OK) {
		snprintf(err, errlen, r == HTTPC_TIMEOUT ? "upstream timeout" : "upstream transport error");
		return r == HTTPC_TIMEOUT ? UPSTREAM_TIMEOUT : UPSTREAM_UNREACHABLE;
	}
	if (status == 200) {
		*resp_out = body;
		*resp_len_out = bodylen;
		return 0;
	}
	{
		struct NameValueParserData data;
		char *ec;
		ParseNameValue(body, (int)bodylen, &data);
		ec = GetValueFromNameValueList(&data, "errorCode");
		if (ec) {
			int code = atoi(ec);
			ClearNameValueList(&data);
			free(body);
			if (code > 0) {
				snprintf(err, errlen, "upnp error %d", code);
				return code;
			}
		} else {
			ClearNameValueList(&data);
		}
	}
	snprintf(err, errlen, "http status %d", status);
	free(body);
	return UPSTREAM_PROTOCOL;
}

/* ensure discovery then execute (with optional one retry after re-discovery) */
static int
soap_action(const char *action, const char *args,
            char **resp_out, size_t *resp_len_out,
            char *err, size_t errlen, int allow_retry)
{
	int r;
	r = ensure_igd_locked(err, errlen);
	if (r != 0)
		return r;
	r = soap_exec_locked(action, args, resp_out, resp_len_out, err, errlen);
	if (r < 0 && allow_retry) {
		g_igd.valid = 0;
		r = ensure_igd_locked(err, errlen);
		if (r == 0)
			r = soap_exec_locked(action, args, resp_out, resp_len_out, err, errlen);
	}
	if (r < 0)
		g_igd.valid = 0;
	return r;
}

static void
build_add_args(char *args, size_t argslen, unsigned short eport, int proto,
               unsigned int lease, const char *desc)
{
	char esc[512];
	relay_xml_escape(desc ? desc : "", esc, sizeof(esc));
	snprintf(args, argslen,
	         "<NewRemoteHost></NewRemoteHost>"
	         "<NewExternalPort>%u</NewExternalPort>"
	         "<NewProtocol>%s</NewProtocol>"
	         "<NewInternalPort>%u</NewInternalPort>"
	         "<NewInternalClient>%s</NewInternalClient>"
	         "<NewEnabled>1</NewEnabled>"
	         "<NewPortMappingDescription>%s</NewPortMappingDescription>"
	         "<NewLeaseDuration>%u</NewLeaseDuration>",
	         (unsigned)eport, proto_str(proto), (unsigned)eport, g_igd.wan_ip,
	         esc, lease);
}

int
upstream_add(unsigned short eport, int proto, unsigned int lease,
             const char *desc, char *err, size_t errlen)
{
	char args[1024];
	char *resp = NULL;
	size_t resplen = 0;
	int r;

	pthread_mutex_lock(&g_mutex);
	r = ensure_igd_locked(err, errlen);
	if (r != 0) {
		pthread_mutex_unlock(&g_mutex);
		return r;
	}
	build_add_args(args, sizeof(args), eport, proto, lease, desc);
	r = soap_exec_locked("AddPortMapping", args, &resp, &resplen, err, errlen);
	if (resp)
		free(resp);
	if (r == 725 && lease != 0) {
		/* upstream only supports permanent leases: retry once with lease=0 */
		build_add_args(args, sizeof(args), eport, proto, 0, desc);
		r = soap_exec_locked("AddPortMapping", args, &resp, &resplen, err, errlen);
		if (resp)
			free(resp);
	}
	if (r < 0)
		g_igd.valid = 0;
	/* AddPortMapping is not idempotent: never retried on transport errors */
	pthread_mutex_unlock(&g_mutex);
	return r;
}

int
upstream_delete(unsigned short eport, int proto, char *err, size_t errlen)
{
	char args[256];
	char *resp = NULL;
	size_t resplen = 0;
	int r;
	pthread_mutex_lock(&g_mutex);
	snprintf(args, sizeof(args),
	         "<NewRemoteHost></NewRemoteHost>"
	         "<NewExternalPort>%u</NewExternalPort>"
	         "<NewProtocol>%s</NewProtocol>",
	         (unsigned)eport, proto_str(proto));
	r = soap_action("DeletePortMapping", args, &resp, &resplen, err, errlen, 1);
	if (resp)
		free(resp);
	pthread_mutex_unlock(&g_mutex);
	if (r == 714)
		return 0; /* NoSuchEntryInArray: already gone */
	return r;
}

int
upstream_get_external_ip(char *ip, size_t iplen, char *err, size_t errlen)
{
	char *resp = NULL;
	size_t resplen = 0;
	int r;
	ip[0] = '\0';
	pthread_mutex_lock(&g_mutex);
	r = soap_action("GetExternalIPAddress", "", &resp, &resplen, err, errlen, 1);
	if (r == 0 && resp) {
		struct NameValueParserData data;
		char *v;
		ParseNameValue(resp, (int)resplen, &data);
		v = GetValueFromNameValueList(&data, "NewExternalIPAddress");
		if (v && v[0]) {
			struct in_addr a;
			if (inet_pton(AF_INET, v, &a) == 1)
				snprintf(ip, iplen, "%s", v);
			else {
				snprintf(err, errlen, "bad NewExternalIPAddress");
				r = UPSTREAM_PROTOCOL;
			}
		} else {
			snprintf(err, errlen, "missing NewExternalIPAddress");
			r = UPSTREAM_PROTOCOL;
		}
		ClearNameValueList(&data);
	}
	if (resp)
		free(resp);
	pthread_mutex_unlock(&g_mutex);
	return r;
}
