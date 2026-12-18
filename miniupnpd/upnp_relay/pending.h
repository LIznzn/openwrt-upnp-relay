/* UPnP-Relay: pending (in-flight) mapping operations (main-loop thread only). */
#ifndef UPNP_RELAY_PENDING_H_INCLUDED
#define UPNP_RELAY_PENDING_H_INCLUDED

#include <time.h>

#include "upnp_relay/relay.h"

struct upnphttp;

#define RELAY_OP_ADD        1
#define RELAY_OP_DELETE     2
#define RELAY_OP_UDP_ADD    3
#define RELAY_OP_UDP_DELETE 4

struct relay_pending {
	unsigned long task_id;
	int op;
	unsigned short eport;
	unsigned short requested_eport;
	int proto;
	char rhost[48];
	char iaddr[16];
	unsigned short iport;
	unsigned int lease;
	char desc[80];
	int any_port;              /* AddAnyPortMapping allowed to pick another port */
	int attempts;
	char action[24];
	char ns[96];
	struct upnphttp *http;     /* NULL for internal (expiry / shutdown) deletions */
	time_t deadline;           /* upnp_time() based fallback timeout */
	int origin;                /* RELAY_ORIGIN_* */
	int pfailure;              /* PCP PREFER_FAILURE: never substitute another port */
	struct relay_udp_ctx udp;  /* Phase 2 NAT-PMP / PCP UDP context */
	relay_udp_complete_cb udp_cb;
	void *opaque;              /* caller-owned, freed by the UDP callback */
	struct relay_pending *next;
};

void pending_init(void);
void pending_free_all(void);
struct relay_pending *pending_new(void);
void pending_unlink(struct relay_pending *p);
struct relay_pending *pending_find_by_key(unsigned short eport, int proto);
struct relay_pending *pending_find_by_task(unsigned long task_id);
struct relay_pending *pending_first(void);
struct relay_pending *pending_next(const struct relay_pending *p);

#endif
