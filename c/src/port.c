#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

    int result = connect(fd, (struct sockaddr *)&addr, sizeof addr);
    if (result == 0)
        printf("%ld/tcp OPEN\n", port);
    else
        printf("%ld/tcp CLOSED (%s)\n", port, strerror(errno));

    close(fd);
    return result == 0 ? 0 : 1;
}
