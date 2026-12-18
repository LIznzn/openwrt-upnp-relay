/* UPnP-Relay: mirror of the mappings created through the relay (main-loop thread only). */
#ifndef UPNP_RELAY_REGISTRY_H_INCLUDED
#define UPNP_RELAY_REGISTRY_H_INCLUDED

#include <time.h>

#define RELAY_MAX_ENTRIES 512
#define RELAY_IADDR_LEN 16
#define RELAY_ERR_LEN 96

struct relay_entry {
	unsigned short eport;
	int proto;                 /* IPPROTO_TCP / IPPROTO_UDP */
	char iaddr[RELAY_IADDR_LEN];
	unsigned short iport;
	unsigned int lease_granted;
	time_t expires_at;         /* upnp_time() based; 0 = none */
	int upstream_established;
	char last_error[RELAY_ERR_LEN];
};

void registry_clear(void);
int registry_count(void);
struct relay_entry *registry_at(int index);
struct relay_entry *registry_find(unsigned short eport, int proto);
struct relay_entry *registry_add(unsigned short eport, int proto, const char *iaddr,
                                 unsigned short iport, unsigned int lease, time_t expires_at);
void registry_remove(unsigned short eport, int proto);
void registry_set_error(unsigned short eport, int proto, const char *err);

#endif
