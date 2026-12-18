#include <stdio.h>
#include <string.h>

#include "upnp_relay/registry.h"

static struct relay_entry g_entries[RELAY_MAX_ENTRIES];
static int g_count = 0;

void
registry_clear(void)
{
	memset(g_entries, 0, sizeof(g_entries));
	g_count = 0;
}

int
registry_count(void)
{
	return g_count;
}

struct relay_entry *
registry_at(int index)
{
	if (index < 0 || index >= g_count)
		return NULL;
	return &g_entries[index];
}

struct relay_entry *
registry_find(unsigned short eport, int proto)
{
	int i;
	for (i = 0; i < g_count; i++) {
		if (g_entries[i].eport == eport && g_entries[i].proto == proto)
			return &g_entries[i];
	}
	return NULL;
}

struct relay_entry *
registry_add(unsigned short eport, int proto, const char *iaddr,
             unsigned short iport, unsigned int lease, time_t expires_at)
{
	struct relay_entry *e = registry_find(eport, proto);
	if (!e) {
		if (g_count >= RELAY_MAX_ENTRIES)
			return NULL;
		e = &g_entries[g_count++];
		memset(e, 0, sizeof(*e));
		e->eport = eport;
		e->proto = proto;
	}
	strncpy(e->iaddr, iaddr ? iaddr : "", sizeof(e->iaddr) - 1);
	e->iaddr[sizeof(e->iaddr) - 1] = '\0';
	e->iport = iport;
	e->lease_granted = lease;
	e->expires_at = expires_at;
	e->upstream_established = 1;
	e->last_error[0] = '\0';
	return e;
}

void
registry_remove(unsigned short eport, int proto)
{
	int i;
	for (i = 0; i < g_count; i++) {
		if (g_entries[i].eport == eport && g_entries[i].proto == proto) {
			if (i < g_count - 1)
				memmove(&g_entries[i], &g_entries[i + 1],
				        sizeof(struct relay_entry) * (size_t)(g_count - 1 - i));
			g_count--;
			memset(&g_entries[g_count], 0, sizeof(struct relay_entry));
			return;
		}
	}
}

void
registry_set_error(unsigned short eport, int proto, const char *err)
{
	struct relay_entry *e = registry_find(eport, proto);
	if (!e)
		return;
	if (err)
		snprintf(e->last_error, sizeof(e->last_error), "%s", err);
	else
		e->last_error[0] = '\0';
}
