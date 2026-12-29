#include "scanner.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define OUTPUT_SIZE 2048

static int poll_calls = 0;
static int eintr_injected = 0;

int __real_poll(struct pollfd *fds, nfds_t nfds, int timeout);

int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    poll_calls++;

    if (!eintr_injected) {
        eintr_injected = 1;
        errno = EINTR;
        return -1;
    }

    return __real_poll(fds, nfds, timeout);
}

static int port_is_available(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd != -1);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);

    int result = bind(fd, (struct sockaddr *)&addr, sizeof addr);

    close(fd);
    return result == 0;
}

static void capture_scan(struct in_addr target, int start, int end,
                         char *output, size_t output_size)
{
    int pipefd[2];
    assert(pipe(pipefd) == 0);

    int saved_stdout = dup(STDOUT_FILENO);
    assert(saved_stdout != -1);

    fflush(stdout);

    assert(dup2(pipefd[1], STDOUT_FILENO) != -1);
    close(pipefd[1]);

    scan_ports(target, start, end, 2);

    fflush(stdout);

    assert(dup2(saved_stdout, STDOUT_FILENO) != -1);
    close(saved_stdout);

    size_t total = 0;

    while (total < output_size - 1) {
        ssize_t bytes_read = read(
            pipefd[0],
            output + total,
            output_size - 1 - total
        );

        if (bytes_read > 0) {
            total += (size_t)bytes_read;
        } else if (bytes_read == 0) {
            break;
        } else if (errno != EINTR) {
            close(pipefd[0]);
            assert(0 && "Failed to read scanner output");
        }
    }

    close(pipefd[0]);

    assert(total > 0);
    output[total] = '\0';
}

int main(void)
{
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(server_fd != -1);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    assert(bind(server_fd, (struct sockaddr *)&addr, sizeof addr) == 0);
    assert(listen(server_fd, 1) == 0);

    socklen_t addr_len = sizeof addr;
    assert(getsockname(server_fd, (struct sockaddr *)&addr, &addr_len) == 0);

    int open_port = ntohs(addr.sin_port);
    int closed_port = 0;

    if (open_port < 65535 && port_is_available(open_port + 1))
        closed_port = open_port + 1;
    else if (open_port > 1 && port_is_available(open_port - 1))
        closed_port = open_port - 1;

    assert(closed_port != 0);

    struct in_addr target;
    assert(inet_pton(AF_INET, "127.0.0.1", &target) == 1);

    int start = open_port < closed_port ? open_port : closed_port;
    int end = open_port > closed_port ? open_port : closed_port;

    char first_output[OUTPUT_SIZE] = {0};
    char second_output[OUTPUT_SIZE] = {0};

    capture_scan(target, start, end, first_output, sizeof first_output);
    capture_scan(target, start, end, second_output, sizeof second_output);

    char expected_open[64];
    snprintf(expected_open, sizeof expected_open,
             "%d/tcp OPEN", open_port);

    assert(strstr(first_output, expected_open) != NULL);
    assert(strstr(first_output, "Closed: 1") != NULL);
    assert(strstr(first_output, "Filtered: 0") != NULL);

    assert(strstr(second_output, expected_open) != NULL);
    assert(strstr(second_output, "Closed: 1") != NULL);
    assert(strstr(second_output, "Filtered: 0") != NULL);

    assert(eintr_injected == 1);
    assert(poll_calls >= 2);

    printf("First scan:\n%s", first_output);
    printf("\nSecond scan:\n%s", second_output);

    printf("\nEINTR was simulated and handled correctly.\n");

    close(server_fd);

    printf("\nAll scanner integration tests passed!\n");

    return 0;
}
