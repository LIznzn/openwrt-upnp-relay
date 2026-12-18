#include <stdlib.h>
#include <string.h>

#include "upnp_relay/pending.h"

static struct relay_pending *g_head = NULL;

void
pending_init(void)
{
	pending_free_all();
}

void
pending_free_all(void)
{
	struct relay_pending *p = g_head;
	while (p) {
		struct relay_pending *n = p->next;
		free(p);
		p = n;
	}
	g_head = NULL;
}

struct relay_pending *
pending_new(void)
{
	struct relay_pending *p = calloc(1, sizeof(*p));
	if (!p)
		return NULL;
	p->next = g_head;
	g_head = p;
	return p;
}

void
pending_unlink(struct relay_pending *p)
{
	struct relay_pending **pp = &g_head;
	while (*pp) {
		if (*pp == p) {
			*pp = p->next;
			p->next = NULL;
			free(p);
			return;
		}
		pp = &(*pp)->next;
	}
}

struct relay_pending *
pending_find_by_key(unsigned short eport, int proto)
{
	struct relay_pending *p;
	for (p = g_head; p; p = p->next) {
		if (p->eport == eport && p->proto == proto)
			return p;
	}
	return NULL;
}

struct relay_pending *
pending_find_by_task(unsigned long task_id)
{
	struct relay_pending *p;
	if (!task_id)
		return NULL;
	for (p = g_head; p; p = p->next) {
		if (p->task_id == task_id)
			return p;
	}
	return NULL;
}

struct relay_pending *
pending_first(void)
{
	return g_head;
}

struct relay_pending *
pending_next(const struct relay_pending *p)
{
	return p ? p->next : NULL;
}
