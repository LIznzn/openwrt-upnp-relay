/* UPnP-Relay: synchronous upstream cascade for miniupnpd (compile-time switch
 * ENABLE_UPNP_RELAY / configure --enable-upnp-relay).
 *
 * Runtime options (config file, upnp_relay_* directives):
 *   upnp_relay_cascade 1|0
 *   upnp_relay_public_ip 1|0
 *   upnp_relay_upstream_timeout_ms 1500
 *   upnp_relay_upstream_discovery_ms 1000
 *   upnp_relay_upstream_cache_ttl_s 600
 *   upnp_relay_workers 4
 *   upnp_relay_shutdown_timeout_ms 2000
 */
#ifndef UPNP_RELAY_RELAY_H_INCLUDED
#define UPNP_RELAY_RELAY_H_INCLUDED

#include <time.h>

struct upnphttp;

/* Phase 2 request origins. The registry distinguishes them only for logging;
 * the two-phase commit path is shared with the SOAP (UPnP IGD) origin. */
#define RELAY_ORIGIN_UPNP     0
#define RELAY_ORIGIN_NATPMP   1
#define RELAY_ORIGIN_PCP      2

/* Saved UDP request context. natpmp.c / pcpserver.c fill this in before
 * handing a request to the relay; the completion callback uses it to build
 * and send the UDP response on the original socket. */
/* Addresses are kept as opaque bytes so this header stays includable from
 * host-side tests that do not have POSIX socket headers. */
#define RELAY_UDP_ADDR_MAX 128

struct relay_udp_ctx {
	int fd;
	unsigned char peer[RELAY_UDP_ADDR_MAX];     /* sockaddr_in / sockaddr_in6 */
	unsigned int peerlen;
	unsigned char receiver[RELAY_UDP_ADDR_MAX]; /* PCP IPv6 only; zero for NAT-PMP */
	unsigned char req[256];
	int req_len;
};

typedef void (*relay_udp_complete_cb)(const struct relay_udp_ctx *ctx,
                                      int status, void *opaque);

/* status passed to the callback: 0 = success, >0 = UPnP SOAP error code,
 * <0 = UPSTREAM_TIMEOUT / transport failure. */
int relay_udp_add(const struct relay_udp_ctx *ctx, int origin,
                  unsigned short eport, int proto, const char *iaddr,
                  unsigned short iport, unsigned int lifetime,
                  const char *desc, int pfailure,
                  relay_udp_complete_cb cb, void *opaque);
int relay_udp_delete(const struct relay_udp_ctx *ctx, int origin,
                     unsigned short eport, int proto,
                     relay_udp_complete_cb cb, void *opaque);

struct relay_config {
	int cascade;
	int public_ip;
	int upstream_timeout_ms;
	int upstream_discovery_ms;
	int upstream_cache_ttl_s;
	int workers;
	int shutdown_timeout_ms;
};

extern struct relay_config relay_cfg;

void relay_config_defaults(void);

int relay_cascade_enabled(void);
int relay_public_ip_enabled(void);

/* SOAP entry points (called from upnpsoap.c when cascade / public_ip enabled) */
void relay_soap_add_mapping(struct upnphttp *h, const char *action, const char *ns, int any_port);
void relay_soap_delete_mapping(struct upnphttp *h, const char *action, const char *ns);

/* build + send a SOAP response (wrapped in the standard envelope) */
void relay_send_soap_response(struct upnphttp *h, const char *inner_body, int len);

/* public IP cache, for upnpdescgen.c (returns NULL when unavailable / disabled) */
const char *relay_public_ip_cached(void);

/* main loop hooks */
int relay_init(void);
void relay_shutdown(void);
int relay_event_fd(void);
void relay_handle_eventfd(void);
void relay_tick(time_t now);
int relay_next_timeout_ms(void);

#endif
