#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* 0 = conectou; caso contrario, devolve o codigo de erro (errno). */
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

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr, "uso: %s <ipv4> <porta>\n", argv[0]);
        return 2;
    }

    char *end;
    long port = strtol(argv[2], &end, 10);
    if (end == argv[2] || *end != '\0' || port < 1 || port > 65535) {
        fprintf(stderr, "porta invalida: %s\n", argv[2]);
        return 2;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) {
        fprintf(stderr, "IP invalido: %s\n", argv[1]);
        return 2;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        perror("socket");
        return 2;
    }

    int error = connect_timeout(fd, &addr, 1000);
    if (error == 0)
        printf("%ld/tcp OPEN\n", port);
    else if (error == ECONNREFUSED)
        printf("%ld/tcp CLOSED\n", port);
    else if (error == ETIMEDOUT)
        printf("%ld/tcp FILTERED (sem resposta)\n", port);
    else
        printf("%ld/tcp ERRO (%s)\n", port, strerror(error));

    close(fd);
    return error == 0 ? 0 : 1;
}
