#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <time.h>

#include "upnp_relay/util.h"

unsigned long long
relay_monotonic_ms(void)
{
#if defined(CLOCK_MONOTONIC)
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (unsigned long long)ts.tv_sec * 1000ULL +
		       (unsigned long long)(ts.tv_nsec / 1000000L);
	}
#endif
	return (unsigned long long)time(NULL) * 1000ULL;
}

#define RL_MAX_KEYS 16
static struct {
	char key[24];
	time_t last;
} rl_table[RL_MAX_KEYS];

void
relay_log_rl(const char *key, int interval_s, int priority,
             const char *fmt, ...)
{
	int i, slot = -1;
	time_t now = time(NULL);
	va_list ap;

	for (i = 0; i < RL_MAX_KEYS; i++) {
		if (rl_table[i].key[0] == '\0') {
			if (slot < 0)
				slot = i;
			continue;
		}
		if (strncmp(rl_table[i].key, key, sizeof(rl_table[i].key) - 1) == 0) {
			if (now - rl_table[i].last < interval_s)
				return;
			rl_table[i].last = now;
			slot = i;
			goto emit;
		}
	}
	if (slot < 0)
		slot = 0;
	strncpy(rl_table[slot].key, key, sizeof(rl_table[slot].key) - 1);
	rl_table[slot].key[sizeof(rl_table[slot].key) - 1] = '\0';
	rl_table[slot].last = now;
emit:
	va_start(ap, fmt);
	vsyslog(priority, fmt, ap);
	va_end(ap);
}

char *
relay_xml_escape(const char *src, char *dst, size_t dstlen)
{
	size_t j = 0;
	if (!src)
		src = "";
	while (*src && j + 7 < dstlen) {
		switch (*src) {
		case '&': memcpy(dst + j, "&amp;", 5); j += 5; break;
		case '<': memcpy(dst + j, "&lt;", 4); j += 4; break;
		case '>': memcpy(dst + j, "&gt;", 4); j += 4; break;
		case '"': memcpy(dst + j, "&quot;", 6); j += 6; break;
		case '\'': memcpy(dst + j, "&apos;", 6); j += 6; break;
		default: dst[j++] = *src; break;
		}
		src++;
	}
	dst[j] = '\0';
	return dst;
}
