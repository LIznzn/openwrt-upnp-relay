/* UPnP-Relay: worker thread pool for blocking upstream I/O. */
#ifndef UPNP_RELAY_WORKER_H_INCLUDED
#define UPNP_RELAY_WORKER_H_INCLUDED

#define RELAY_TASK_ADD        1
#define RELAY_TASK_DELETE     2
#define RELAY_TASK_GET_EXT_IP 3

struct relay_result {
	unsigned long id;
	int op;
	int status;            /* 0 ok; >0 UPnP error code; <0 transport error */
	unsigned short eport;
	int proto;
	char ext_ip[46];
	char err[96];
};

int worker_init(int nthreads);
void worker_stop(void);
int worker_running(void);

/* returns task id (>0), 0 on failure */
unsigned long worker_submit(int op, unsigned short eport, int proto,
                            unsigned int lease, const char *desc);

/* non-blocking: returns 1 if a result was taken */
int worker_take_result(struct relay_result *out);

/* eventfd to be polled by the main loop (-1 when not running) */
int worker_event_fd(void);

#endif
