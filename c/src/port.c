#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int connect_timeout(int fd, const struct sockaddr_in *addr, int ms)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1)
        return errno;

    if (connect(fd, (const struct sockaddr *)addr, sizeof *addr) == 0)
        return 0;
    if (errno != EINPROGRESS)
        return errno;

    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    int ready = poll(&pfd, 1, ms);
    if (ready == 0)
        return ETIMEDOUT;
    if (ready == -1)
        return errno;

    int error = 0;
    socklen_t len = sizeof error;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == -1)
        return errno;
    return error;
}

static void scan_port(struct sockaddr_in addr, int port)
{
    addr.sin_port = htons((uint16_t)port);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        perror("socket");
        return;
    }

    int error = connect_timeout(fd, &addr, 1000);
    if (error == 0)
        printf("%d/tcp OPEN\n", port);
    else if (error == ECONNREFUSED)
        printf("%d/tcp CLOSED\n", port);
    else if (error == ETIMEDOUT)
        printf("%d/tcp FILTERED (sem resposta)\n", port);
    else
        printf("%d/tcp ERRO (%s)\n", port, strerror(error));

    close(fd);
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

    for (int port = start; port <= end; port++)
        scan_port(addr, port);

    return 0;
}
