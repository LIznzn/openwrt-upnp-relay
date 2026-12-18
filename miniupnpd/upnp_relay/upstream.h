/* UPnP-Relay: upstream IGD client (SSDP discovery + SOAP Add/Delete/GetExternalIPAddress).
 * Transport: http_client.c (source address bound to WAN IP, total timeout upstream_timeout_ms).
 * All public functions are thread-safe (serialized by an internal mutex); they are
 * called from the relay worker threads only.
 */
#ifndef UPNP_RELAY_UPSTREAM_H_INCLUDED
#define UPNP_RELAY_UPSTREAM_H_INCLUDED

#include <stddef.h>

/* return values of upstream_add/upstream_delete/upstream_get_external_ip:
 *   0                       success
 *   > 0                     UPnP error code (718, 714, 725, 606, 501, ...)
 *   UPSTREAM_TIMEOUT (-1)   timeout
 *   UPSTREAM_UNREACHABLE (-2) connect / protocol error
 *   UPSTREAM_PROTOCOL (-3)  bad response
 */
#define UPSTREAM_TIMEOUT     (-1)
#define UPSTREAM_UNREACHABLE (-2)
#define UPSTREAM_PROTOCOL    (-3)

void upstream_reset(void);

int upstream_add(unsigned short eport, int proto, unsigned int lease,
                 const char *desc, char *err, size_t errlen);
int upstream_delete(unsigned short eport, int proto, char *err, size_t errlen);
int upstream_get_external_ip(char *ip, size_t iplen, char *err, size_t errlen);

#endif
