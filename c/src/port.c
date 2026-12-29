#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define BATCH 100
#define TIMEOUT_MS 1000

static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

/* Inicia a conexao sem bloquear. Devolve 0, EINPROGRESS ou um erro. */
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
    struct pollfd fds[BATCH];
    int errors[BATCH];
    int pending = 0;

    for (int i = 0; i < count; i++) {
        int fd;
        errors[i] = start_connect(addr, first + i, &fd);
        fds[i] = (struct pollfd){.fd = fd, .events = POLLOUT};

        if (errors[i] == EINPROGRESS) {
            pending++;
        } else if (fd != -1) {
            close(fd);
            fds[i].fd = -1; /* poll ignora fd negativo */
        }
    }

    long deadline = now_ms() + TIMEOUT_MS;

    while (pending > 0) {
        long left = deadline - now_ms();
        if (left <= 0 || poll(fds, (nfds_t)count, (int)left) <= 0)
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

        if (fds[i].fd != -1) { /* sobrou sem resposta */
            close(fds[i].fd);
            errors[i] = ETIMEDOUT;
        }

        if (errors[i] == 0)
            printf("%d/tcp OPEN\n", port);
        else if (errors[i] == ECONNREFUSED)
            printf("%d/tcp CLOSED\n", port);
        else if (errors[i] == ETIMEDOUT)
            printf("%d/tcp FILTERED (sem resposta)\n", port);
        else
            printf("%d/tcp ERRO (%s)\n", port, strerror(errors[i]));
    }
}

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr, "uso: %s <ipv4> <inicio-fim>\n", argv[0]);
        return 2;
    }

    int start, end;
    char extra;
    if (sscanf(argv[2], "%d-%d%c", &start, &end, &extra) != 2 ||
        start < 1 || end > 65535 || start > end) {
        fprintf(stderr, "intervalo invalido: %s\n", argv[2]);
        return 2;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) {
        fprintf(stderr, "IP invalido: %s\n", argv[1]);
        return 2;
    }

    for (int first = start; first <= end; first += BATCH) {
        int left = end - first + 1;
        scan_batch(addr, first, left < BATCH ? left : BATCH);
    }

    return 0;
}
