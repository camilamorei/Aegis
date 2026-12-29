#include "scanner.h"

#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TIMEOUT_MS 1000

static int closed_count = 0;
static int filtered_count = 0;

static int now_ms(long long *result)
{
    struct timespec t;

    if (clock_gettime(CLOCK_MONOTONIC, &t) == -1)
        return -1;

    *result = t.tv_sec * 1000LL + t.tv_nsec / 1000000LL;
    return 0;
}

static int start_connect(struct sockaddr_in addr, int port, int *fd)
{
    addr.sin_port = htons((uint16_t)port);

    *fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);

    if (*fd == -1)
        return errno;

    if (connect(*fd, (struct sockaddr *)&addr, sizeof addr) == 0)
        return 0;

    return errno;
}

/*
 * On loopback the kernel may pick the destination port as the source port,
 * so the socket connects to itself and nothing is actually listening.
 */
static int check_self_connect(int fd)
{
    struct sockaddr_in local;
    struct sockaddr_in peer;
    socklen_t local_len = sizeof local;
    socklen_t peer_len = sizeof peer;

    if (getsockname(fd, (struct sockaddr *)&local, &local_len) == -1)
        return errno;

    if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) == -1)
        return errno == ENOTCONN ? 0 : errno;

    if (local.sin_port == peer.sin_port &&
        local.sin_addr.s_addr == peer.sin_addr.s_addr)
        return ECONNREFUSED;

    return 0;
}

/* Never ask for more sockets than the process may hold (poll needs this). */
static int limit_batch(int batch)
{
    struct rlimit limit;

    if (getrlimit(RLIMIT_NOFILE, &limit) == 0 &&
        limit.rlim_cur != RLIM_INFINITY &&
        limit.rlim_cur < (rlim_t)batch)
        return limit.rlim_cur > 0 ? (int)limit.rlim_cur : 1;

    return batch;
}

/* Returns how many ports were consumed; clears *complete on errors. */
static int scan_batch(struct sockaddr_in addr, int first, int count,
                      int *complete)
{
    struct pollfd fds[SCANNER_MAX_BATCH];
    int errors[SCANNER_MAX_BATCH];
    int pending = 0;
    int poll_error = 0;

    for (int i = 0; i < count; i++) {
        int fd;

        errors[i] = start_connect(addr, first + i, &fd);

        /*
         * Out of descriptors while some are still in flight: end the batch
         * here and retry this port once they have been closed.
         */
        if (fd == -1 && (errors[i] == EMFILE || errors[i] == ENFILE) &&
            pending > 0) {
            count = i;
            break;
        }

        if (errors[i] == 0)
            errors[i] = check_self_connect(fd);

        fds[i] = (struct pollfd){.fd = fd, .events = POLLOUT};

        if (errors[i] == EINPROGRESS) {
            pending++;
        } else if (fd != -1) {
            close(fd);
            fds[i].fd = -1;
        }
    }

    long long deadline;

    if (now_ms(&deadline) == -1) {
        poll_error = errno;
        *complete = 0;
    } else {
        deadline += TIMEOUT_MS;
    }

    while (pending > 0 && poll_error == 0) {
        long long current;

        if (now_ms(&current) == -1) {
            poll_error = errno;
            *complete = 0;
            break;
        }

        long long left = deadline - current;

        if (left <= 0)
            break;

        int ready = poll(fds, (nfds_t)count, (int)left);

        if (ready < 0) {
            if (errno == EINTR)
                continue;

            poll_error = errno;
            break;
        }

        if (ready == 0)
            break;

        for (int i = 0; i < count; i++) {
            if (fds[i].fd == -1 || fds[i].revents == 0)
                continue;

            if (fds[i].revents & POLLNVAL) {
                errors[i] = EBADF;
                fds[i].fd = -1;
                pending--;
                continue;
            }

            socklen_t len = sizeof errors[i];

            if (getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR,
                           &errors[i], &len) == -1)
                errors[i] = errno;

            if (errors[i] == 0)
                errors[i] = check_self_connect(fds[i].fd);

            close(fds[i].fd);
            fds[i].fd = -1;
            pending--;
        }
    }

    for (int i = 0; i < count; i++) {
        int port = first + i;

        if (fds[i].fd != -1) {
            close(fds[i].fd);

            if (poll_error != 0)
                errors[i] = poll_error;
            else
                errors[i] = ETIMEDOUT;
        }

        if (errors[i] == 0) {
            printf("%d/tcp OPEN\n", port);
        } else if (errors[i] == ECONNREFUSED) {
            closed_count++;
        } else if (errors[i] == ETIMEDOUT) {
            filtered_count++;
        } else {
            printf("%d/tcp ERROR (%s)\n", port, strerror(errors[i]));
            *complete = 0;
        }
    }

    return count;
}

int scan_ports(struct in_addr address, int start, int end, int batch)
{
    if (start < 1 || end > 65535 || start > end ||
        batch < 1 || batch > SCANNER_MAX_BATCH) {
        errno = EINVAL;
        return -1;
    }

    int complete = 1;
    batch = limit_batch(batch);

    closed_count = 0;
    filtered_count = 0;

    struct sockaddr_in addr = {0};

    addr.sin_family = AF_INET;
    addr.sin_addr = address;

    for (int first = start; first <= end; ) {
        int left = end - first + 1;
        int count = left < batch ? left : batch;

        first += scan_batch(addr, first, count, &complete);
    }

    printf("\nSummary:\n");
    printf("Closed: %d\n", closed_count);
    printf("Filtered: %d\n", filtered_count);

    return complete ? 0 : -1;
}
