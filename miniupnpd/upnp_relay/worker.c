#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <syslog.h>
#include <unistd.h>

#include "upnp_relay/worker.h"
#include "upnp_relay/upstream.h"

struct task_node {
	unsigned long id;
	int op;
	unsigned short eport;
	int proto;
	unsigned int lease;
	char desc[96];
	struct task_node *next;
};

struct result_node {
	struct relay_result res;
	struct result_node *next;
};

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static struct task_node *g_tasks_head = NULL, *g_tasks_tail = NULL;
static struct result_node *g_results_head = NULL, *g_results_tail = NULL;
static pthread_t g_threads[32];
static int g_nthreads = 0;
static int g_running = 0;
static int g_stopping = 0;
static int g_eventfd = -1;
static unsigned long g_next_id = 1;

#define MAX_PENDING_TASKS 512
static int g_queued = 0;

static void
push_result(const struct relay_result *r)
{
	struct result_node *n = malloc(sizeof(*n));
	if (!n)
		return;
	n->res = *r;
	n->next = NULL;
	pthread_mutex_lock(&g_mu);
	if (g_results_tail)
		g_results_tail->next = n;
	else
		g_results_head = n;
	g_results_tail = n;
	pthread_mutex_unlock(&g_mu);
	if (g_eventfd >= 0) {
		uint64_t one = 1;
		ssize_t w = write(g_eventfd, &one, sizeof(one));
		(void)w;
	}
}

static void *
worker_thread(void *arg)
{
	(void)arg;
	for (;;) {
		struct task_node *t;
		struct relay_result res;

		pthread_mutex_lock(&g_mu);
		while (!g_tasks_head && !g_stopping)
			pthread_cond_wait(&g_cond, &g_mu);
		if (!g_tasks_head && g_stopping) {
			pthread_mutex_unlock(&g_mu);
			break;
		}
		t = g_tasks_head;
		g_tasks_head = t->next;
		if (!g_tasks_head)
			g_tasks_tail = NULL;
		g_queued--;
		pthread_mutex_unlock(&g_mu);

		memset(&res, 0, sizeof(res));
		res.id = t->id;
		res.op = t->op;
		res.eport = t->eport;
		res.proto = t->proto;
		res.status = 0;
		switch (t->op) {
		case RELAY_TASK_ADD:
			res.status = upstream_add(t->eport, t->proto, t->lease, t->desc,
			                          res.err, sizeof(res.err));
			break;
		case RELAY_TASK_DELETE:
			res.status = upstream_delete(t->eport, t->proto, res.err, sizeof(res.err));
			break;
		case RELAY_TASK_GET_EXT_IP:
			res.status = upstream_get_external_ip(res.ext_ip, sizeof(res.ext_ip),
			                                      res.err, sizeof(res.err));
			break;
		default:
			res.status = UPSTREAM_PROTOCOL;
			break;
		}
		free(t);
		push_result(&res);
	}
	return NULL;
}

int
worker_init(int nthreads)
{
	int i;
	if (g_running)
		return 0;
	if (nthreads < 1)
		nthreads = 1;
	if (nthreads > 32)
		nthreads = 32;
	g_eventfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (g_eventfd < 0) {
		syslog(LOG_ERR, "upnp-relay: eventfd() failed: %m");
		return -1;
	}
	g_stopping = 0;
	g_next_id = 1;
	g_nthreads = 0;
	for (i = 0; i < nthreads; i++) {
		if (pthread_create(&g_threads[i], NULL, worker_thread, NULL) != 0) {
			syslog(LOG_ERR, "upnp-relay: pthread_create() failed: %m");
			break;
		}
		g_nthreads++;
	}
	if (g_nthreads == 0) {
		close(g_eventfd);
		g_eventfd = -1;
		return -1;
	}
	g_running = 1;
	syslog(LOG_INFO, "upnp-relay: worker pool started (%d threads)", g_nthreads);
	return 0;
}

void
worker_stop(void)
{
	int i;
	if (!g_running)
		return;
	pthread_mutex_lock(&g_mu);
	g_stopping = 1;
	pthread_cond_broadcast(&g_cond);
	pthread_mutex_unlock(&g_mu);
	for (i = 0; i < g_nthreads; i++)
		pthread_join(g_threads[i], NULL);
	g_nthreads = 0;
	g_running = 0;
	if (g_eventfd >= 0) {
		close(g_eventfd);
		g_eventfd = -1;
	}
	/* free any leftover results */
	pthread_mutex_lock(&g_mu);
	while (g_results_head) {
		struct result_node *n = g_results_head;
		g_results_head = n->next;
		free(n);
	}
	g_results_tail = NULL;
	g_tasks_head = g_tasks_tail = NULL;
	g_queued = 0;
	pthread_mutex_unlock(&g_mu);
}

int
worker_running(void)
{
	return g_running;
}

int
worker_event_fd(void)
{
	return g_running ? g_eventfd : -1;
}

unsigned long
worker_submit(int op, unsigned short eport, int proto,
              unsigned int lease, const char *desc)
{
	struct task_node *t;
	unsigned long id = 0;

	if (!g_running)
		return 0;
	t = calloc(1, sizeof(*t));
	if (!t)
		return 0;
	pthread_mutex_lock(&g_mu);
	if (g_queued >= MAX_PENDING_TASKS) {
		pthread_mutex_unlock(&g_mu);
		free(t);
		return 0;
	}
	id = g_next_id++;
	t->id = id;
	t->op = op;
	t->eport = eport;
	t->proto = proto;
	t->lease = lease;
	if (desc) {
		strncpy(t->desc, desc, sizeof(t->desc) - 1);
		t->desc[sizeof(t->desc) - 1] = '\0';
	}
	t->next = NULL;
	if (g_tasks_tail)
		g_tasks_tail->next = t;
	else
		g_tasks_head = t;
	g_tasks_tail = t;
	g_queued++;
	pthread_cond_signal(&g_cond);
	pthread_mutex_unlock(&g_mu);
	return id;
}

int
worker_take_result(struct relay_result *out)
{
	struct result_node *n;
	pthread_mutex_lock(&g_mu);
	n = g_results_head;
	if (!n) {
		pthread_mutex_unlock(&g_mu);
		return 0;
	}
	g_results_head = n->next;
	if (!g_results_head)
		g_results_tail = NULL;
	pthread_mutex_unlock(&g_mu);
	*out = n->res;
	free(n);
	return 1;
}
