/* UPnP-Relay: minimal HTTP/1.1 client for talking to the upstream IGD.
 * - binds the source address (WAN IP) when given
 * - whole request (connect + send + receive) bounded by timeout_ms
 * - decodes Transfer-Encoding: chunked
 */
#ifndef UPNP_RELAY_HTTP_CLIENT_H_INCLUDED
#define UPNP_RELAY_HTTP_CLIENT_H_INCLUDED

#include <stddef.h>

#define HTTPC_OK       0
#define HTTPC_TIMEOUT (-1)
#define HTTPC_ERR     (-2)

/* src_ip: local IPv4 address to bind (NULL = any)
 * host: IPv4 literal or hostname
 * port: TCP port
 * request/reqlen: full HTTP request bytes
 * timeout_ms: total budget
 * status_out: HTTP status code
 * body_out: malloc'd NUL-terminated response body (chunked decoded); caller frees
 * body_len_out: body length
 * returns HTTPC_OK / HTTPC_TIMEOUT / HTTPC_ERR
 */
int http_client_request(const char *src_ip, const char *host, unsigned short port,
                        const char *request, size_t reqlen, int timeout_ms,
                        int *status_out, char **body_out, size_t *body_len_out);

#endif
