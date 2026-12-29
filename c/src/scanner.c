#include "scanner.h"

#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_BATCH 4096
#define TIMEOUT_MS 1000

static int closed_count = 0;
static int filtered_count = 0;

static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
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

static void scan_batch(struct sockaddr_in addr, int first, int count)
{
    struct pollfd fds[MAX_BATCH];
    int errors[MAX_BATCH];
    int pending = 0;
    int poll_error = 0;

    for (int i = 0; i < count; i++) {
        int fd;

        errors[i] = start_connect(addr, first + i, &fd);
        fds[i] = (struct pollfd){.fd = fd, .events = POLLOUT};

        if (errors[i] == EINPROGRESS) {
            pending++;
        } else if (fd != -1) {
            close(fd);
            fds[i].fd = -1;
        }
    }

    long deadline = now_ms() + TIMEOUT_MS;

    while (pending > 0) {
        long left = deadline - now_ms();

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
        }
    }
}

void scan_ports(struct in_addr address, int start, int end, int batch)
{
    closed_count = 0;
    filtered_count = 0;

    struct sockaddr_in addr = {0};

    addr.sin_family = AF_INET;
    addr.sin_addr = address;

    for (int first = start; first <= end; ) {
        int left = end - first + 1;
        int count = left < batch ? left : batch;

        scan_batch(addr, first, count);
        first += count;
    }

    printf("\nSummary:\n");
    printf("Closed: %d\n", closed_count);
    printf("Filtered: %d\n", filtered_count);
}
