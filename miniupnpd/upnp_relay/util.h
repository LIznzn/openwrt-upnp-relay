/* UPnP-Relay: small helpers (monotonic time, rate-limited logging, XML escape). */
#ifndef UPNP_RELAY_UTIL_H_INCLUDED
#define UPNP_RELAY_UTIL_H_INCLUDED

#include <stddef.h>
#include <time.h>

/* monotonic milliseconds (for timeouts that must not be affected by clock jumps) */
unsigned long long relay_monotonic_ms(void);

/* syslog with per-key rate limiting (key is a short literal) */
void relay_log_rl(const char *key, int interval_s, int priority,
                  const char *fmt, ...);

/* escape &, <, >, ", ' into dst (up to dstlen-1 chars + NUL). returns dst. */
char *relay_xml_escape(const char *src, char *dst, size_t dstlen);

#endif
