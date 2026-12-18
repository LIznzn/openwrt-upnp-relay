#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "upnp_relay/http_client.h"
#include "upnp_relay/util.h"

#define HTTPC_MAX_RESPONSE (300 * 1024)

static int
remaining_ms(unsigned long long deadline)
{
	unsigned long long now = relay_monotonic_ms();
	if (now >= deadline)
		return 0;
	return (int)(deadline - now);
}

static int
wait_fd(int fd, short events, unsigned long long deadline)
{
	struct pollfd pfd;
	int r;
	for (;;) {
		int rem = remaining_ms(deadline);
		if (rem <= 0)
			return HTTPC_TIMEOUT;
		pfd.fd = fd;
		pfd.events = events;
		pfd.revents = 0;
		r = poll(&pfd, 1, rem);
		if (r > 0)
			return 0;
		if (r == 0)
			return HTTPC_TIMEOUT;
		if (errno == EINTR) {
			if (remaining_ms(deadline) <= 0)
				return HTTPC_TIMEOUT;
			continue;
		}
		return HTTPC_ERR;
	}
}

/* decode chunked body; returns malloc'd buffer or NULL */
static char *
decode_chunked(const char *p, size_t len, size_t *out_len)
{
	char *out = malloc(len + 1);
	size_t o = 0, i = 0;
	if (!out)
		return NULL;
	while (i < len) {
		/* hex size */
		char *end = NULL;
		unsigned long sz = strtoul(p + i, &end, 16);
		if (!end || end == p + i)
			break;
		i = (size_t)(end - p);
		/* skip optional ;extensions and CRLF */
		while (i < len && p[i] != '\n')
			i++;
		if (i >= len)
			break;
		i++; /* skip \n */
		if (sz == 0)
			break; /* last chunk */
		if (i + sz > len)
			sz = len - i;
		memcpy(out + o, p + i, sz);
		o += sz;
		i += sz;
		/* skip trailing CRLF after chunk data */
		while (i < len && (p[i] == '\r' || p[i] == '\n'))
			i++;
	}
	out[o] = '\0';
	*out_len = o;
	return out;
}

int
http_client_request(const char *src_ip, const char *host, unsigned short port,
                    const char *request, size_t reqlen, int timeout_ms,
                    int *status_out, char **body_out, size_t *body_len_out)
{
	struct sockaddr_in dest;
	struct sockaddr_in src;
	int fd = -1;
	unsigned long long deadline;
	int r;
	size_t sent = 0;
	char *buf = NULL;
	size_t buflen = 0, bufcap = 0;
	int header_done = 0;
	int content_length = -1;
	int chunked = 0;
	int done = 0;
	char *body = NULL;
	size_t bodylen = 0;
	const char *hdr_end = NULL;
	int status = 0;

	if (status_out) *status_out = 0;
	if (body_out) *body_out = NULL;
	if (body_len_out) *body_len_out = 0;

	deadline = relay_monotonic_ms() + (unsigned long long)(timeout_ms > 0 ? timeout_ms : 1);

	memset(&dest, 0, sizeof(dest));
	dest.sin_family = AF_INET;
	dest.sin_port = htons(port);
	if (inet_pton(AF_INET, host, &dest.sin_addr) <= 0) {
		struct addrinfo hints, *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
			return HTTPC_ERR;
		}
		dest.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
		freeaddrinfo(res);
	}

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return HTTPC_ERR;

	if (src_ip && src_ip[0]) {
		memset(&src, 0, sizeof(src));
		src.sin_family = AF_INET;
		src.sin_port = 0;
		if (inet_pton(AF_INET, src_ip, &src.sin_addr) == 1) {
			if (bind(fd, (struct sockaddr *)&src, sizeof(src)) < 0) {
				close(fd);
				return HTTPC_ERR;
			}
		}
	}

	if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) < 0) {
		close(fd);
		return HTTPC_ERR;
	}

	r = connect(fd, (struct sockaddr *)&dest, sizeof(dest));
	if (r < 0 && errno != EINPROGRESS) {
		close(fd);
		return HTTPC_ERR;
	}
	if (r < 0) {
		int soerr = 0;
		socklen_t sl = sizeof(soerr);
		r = wait_fd(fd, POLLOUT, deadline);
		if (r != 0) {
			close(fd);
			return r;
		}
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr != 0) {
			close(fd);
			return HTTPC_ERR;
		}
	}

	/* send request */
	while (sent < reqlen) {
		ssize_t n = send(fd, request + sent, reqlen - sent, 0);
		if (n > 0) {
			sent += (size_t)n;
			continue;
		}
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
			r = wait_fd(fd, POLLOUT, deadline);
			if (r != 0) {
				close(fd);
				return r;
			}
			continue;
		}
		close(fd);
		return HTTPC_ERR;
	}

	/* receive response */
	for (;;) {
		ssize_t n;
		if (!header_done) {
			/* check whether headers are complete */
			size_t i;
			for (i = 0; i + 3 < buflen; i++) {
				if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n') {
					header_done = 1;
					hdr_end = buf + i + 4;
					break;
				}
			}
			if (header_done) {
				const char *line = buf;
				const char *p;
				status = atoi(line + 9); /* after "HTTP/1.x " */
				p = hdr_end - 4;
				/* scan headers */
				p = memchr(buf, '\n', (size_t)(hdr_end - buf));
				while (p && p < hdr_end) {
					const char *e;
					p++;
					e = strstr(p, "\r\n");
					if (!e || e >= hdr_end)
						break;
					if (strncasecmp(p, "Content-Length:", 15) == 0) {
						content_length = atoi(p + 15);
					} else if (strncasecmp(p, "Transfer-Encoding:", 18) == 0 &&
					           strcasestr(p, "chunked") &&
					           strcasestr(p, "chunked") < e) {
						chunked = 1;
					}
					p = e + 2;
				}
				if (!chunked && content_length < 0) {
					/* read until close */
				}
			}
		}
		if (header_done) {
			size_t blen = buflen - (size_t)(hdr_end - buf);
			if (chunked) {
				/* look for the terminating "0\r\n\r\n" sequence */
				const char *b = hdr_end;
				size_t i;
				int complete = 0;
				for (i = 0; i + 4 < blen; i++) {
					if (b[i] == '0' && b[i+1] == '\r' && b[i+2] == '\n' && b[i+3] == '\r' && b[i+4] == '\n') {
						/* must be preceded by CRLF or be at start */
						if (i == 0 || (b[i-2] == '\r' && b[i-1] == '\n')) {
							complete = 1;
							break;
						}
					}
				}
				if (complete)
					done = 1;
			} else if (content_length >= 0) {
				if (blen >= (size_t)content_length)
					done = 1;
			}
		}
		if (done)
			break;

		/* grow buffer */
		if (buflen + 4096 > bufcap) {
			size_t ncap = bufcap ? bufcap * 2 : 8192;
			char *nb;
			if (ncap > HTTPC_MAX_RESPONSE)
				ncap = HTTPC_MAX_RESPONSE;
			if (ncap <= buflen + 1)
				break; /* limit reached */
			nb = realloc(buf, ncap + 1);
			if (!nb)
				break;
			buf = nb;
			bufcap = ncap;
		}
		r = wait_fd(fd, POLLIN, deadline);
		if (r == HTTPC_TIMEOUT) {
			if (buf) free(buf);
			close(fd);
			return HTTPC_TIMEOUT;
		}
		if (r != 0) {
			if (buf) free(buf);
			close(fd);
			return HTTPC_ERR;
		}
		n = recv(fd, buf + buflen, bufcap - buflen, 0);
		if (n > 0) {
			buflen += (size_t)n;
			buf[buflen] = '\0';
			continue;
		}
		if (n == 0) {
			done = 1;
			break;
		}
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			continue;
		if (buf) free(buf);
		close(fd);
		return HTTPC_ERR;
	}
	close(fd);
	if (!buf) {
		return HTTPC_ERR;
	}
	if (!header_done) {
		free(buf);
		return HTTPC_ERR;
	}
	if (!done) {
		/* could not complete within limits/deadline */
		free(buf);
		return HTTPC_TIMEOUT;
	}
	bodylen = buflen - (size_t)(hdr_end - buf);
	if (chunked) {
		body = decode_chunked(hdr_end, bodylen, &bodylen);
	} else {
		if (content_length >= 0 && bodylen > (size_t)content_length)
			bodylen = (size_t)content_length;
		body = malloc(bodylen + 1);
		if (body) {
			memcpy(body, hdr_end, bodylen);
			body[bodylen] = '\0';
		}
	}
	free(buf);
	if (!body)
		return HTTPC_ERR;
	if (status_out) *status_out = status;
	if (body_out) *body_out = body; else free(body);
	if (body_len_out) *body_len_out = bodylen;
	return HTTPC_OK;
}
