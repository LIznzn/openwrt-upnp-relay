/* UPnP-Relay: cached external IP address obtained from the upstream IGD
 * via GetExternalIPAddress (TTL 60s, refreshed asynchronously; no probing). */
#ifndef UPNP_RELAY_PUBLIC_IP_H_INCLUDED
#define UPNP_RELAY_PUBLIC_IP_H_INCLUDED

#include <time.h>

struct upnphttp;

void public_ip_init(void);
void public_ip_reset(void);
void public_ip_kick(void);
void public_ip_soap(struct upnphttp *h, const char *action, const char *ns);
void public_ip_tick(time_t now);
void public_ip_on_result(int ok, const char *ip, const char *err);
const char *public_ip_cached(void);
int public_ip_next_due(time_t now); /* seconds until next due action, -1 if none */

#endif
