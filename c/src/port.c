
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_BATCH 100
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

static int parse_number(const char *str, long min, long max, long *result)
{
    char *endptr;

    errno = 0;
    long value = strtol(str, &endptr, 10);

    if (errno == ERANGE || str == endptr || *endptr != '\0')
        return -1;

    if (value < min || value > max)
        return -1;

    *result = value;
    return 0;
}

static int parse_range(const char *str, int *start, int *end)
{
    char *separator = strchr(str, '-');

    if (separator == NULL || separator == str || separator[1] == '\0')
        return -1;

    size_t first_len = (size_t)(separator - str);
    char first[32];

    if (first_len >= sizeof first)
        return -1;

    memcpy(first, str, first_len);
    first[first_len] = '\0';

    long first_port;
    long last_port;

    if (parse_number(first, 1, 65535, &first_port) != 0 ||
        parse_number(separator + 1, 1, 65535, &last_port) != 0 ||
        first_port > last_port)
        return -1;

    *start = (int)first_port;
    *end = (int)last_port;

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

static void scan_batch(struct sockaddr_in addr, int first, int count)
{
    struct pollfd fds[MAX_BATCH];
    int errors[MAX_BATCH];
    int pending = 0;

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

        if (ready < 0 && errno == EINTR)
            continue;

        if (ready <= 0)
            break;

        for (int i = 0; i < count; i++) {
            if (fds[i].fd == -1 || fds[i].revents == 0)
                continue;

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
            errors[i] = ETIMEDOUT;
        }

        if (errors[i] == 0) {
            printf("%d/tcp OPEN\n", port);
        } else if (errors[i] == ECONNREFUSED) {
            closed_count++;
        } else if (errors[i] == ETIMEDOUT) {
            filtered_count++;
        } else {
            printf("%d/tcp ERRO (%s)\n", port, strerror(errors[i]));
        }
    }
}

int main(int argc, char *argv[])
{
    if (argc != 3 && argc != 4) {
        fprintf(stderr,
                "uso: %s <ipv4> <inicio-fim> [concorrencia]\n",
                argv[0]);
        return 2;
    }

    int start;
    int end;

    if (parse_range(argv[2], &start, &end) != 0) {
        fprintf(stderr, "intervalo invalido: %s\n", argv[2]);
        return 2;
    }

    int batch = DEFAULT_BATCH;

    if (argc == 4) {
        long value;

        if (parse_number(argv[3], 1, MAX_BATCH, &value) != 0) {
            fprintf(stderr, "concorrencia invalida (1-%d)\n", MAX_BATCH);
            return 2;
        }

        batch = (int)value;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;

    if (inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) {
        fprintf(stderr, "IP invalido: %s\n", argv[1]);
        return 2;
    }

    for (int first = start; first <= end; ) {
        int left = end - first + 1;
        int count = left < batch ? left : batch;

        scan_batch(addr, first, count);
        first += count;
    }

    printf("\nResumo:\n");
    printf("Fechadas: %d\n", closed_count);
    printf("Filtradas: %d\n", filtered_count);

    return 0;
}
