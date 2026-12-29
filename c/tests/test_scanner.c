#include "scanner.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define OUTPUT_SIZE 2048

#define CHECK(condition)                                                   \
    do {                                                                   \
        if (!(condition)) {                                                \
            fprintf(stderr, "FAILED: %s:%d: %s\n",                         \
                    __FILE__, __LINE__, #condition);                       \
            exit(EXIT_FAILURE);                                            \
        }                                                                  \
    } while (0)

static int poll_calls = 0;
static int eintr_injected = 0;
static int poll_failure_enabled = 0;
static int poll_timeout_enabled = 0;
static int poll_nval_enabled = 0;
static int poll_err_enabled = 0;
static int poll_hup_enabled = 0;
static int socket_failure_enabled = 0;
static int socket_failure_once_enabled = 0;
static int socket_calls = 0;
static int getsockopt_failure_enabled = 0;
static int getsockopt_calls = 0;
static int eintr_forever_enabled = 0;
static int connect_immediate_enabled = 0;
static int connect_pending_enabled = 0;
static int self_connect_enabled = 0;
static int unreachable_enabled = 0;
static int connect_calls = 0;
static int clock_failure_enabled = 0;
static int clock_failure_at_call = 0;
static int clock_calls = 0;

/* Ownership tracking for descriptors created by the scanner. */
static int tracking = 0;
static char scanner_owns[65536];
static int live_fds = 0;
static int bad_closes = 0;
static nfds_t max_nfds = 0;
static int scan_status = 0;

int __real_close(int fd);
int __real_poll(struct pollfd *fds, nfds_t nfds, int timeout);
int __real_socket(int domain, int type, int protocol);
int __real_connect(int sockfd, const struct sockaddr *addr,
                   socklen_t addrlen);
int __real_getsockopt(int sockfd, int level, int optname,
                      void *optval, socklen_t *optlen);
int __real_clock_gettime(clockid_t clock_id, struct timespec *tp);

int __wrap_clock_gettime(clockid_t clock_id, struct timespec *tp)
{
    if (clock_failure_enabled) {
        clock_calls++;

        if (clock_calls == clock_failure_at_call) {
            /*
             * Keep a valid timestamp so the current scanner
             * implementation can be tested deterministically.
             */
            if (__real_clock_gettime(clock_id, tp) == -1)
                return -1;

            errno = EIO;
            return -1;
        }
    }

    return __real_clock_gettime(clock_id, tp);
}

static void release_fd(int fd)
{
    if (fd >= 0 && fd < 65536 && scanner_owns[fd]) {
        scanner_owns[fd] = 0;
        live_fds--;
    } else {
        bad_closes++;
    }
}

int __wrap_close(int fd)
{
    if (tracking)
        release_fd(fd);

    return __real_close(fd);
}

int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    poll_calls++;

    if (nfds > max_nfds)
        max_nfds = nfds;

    CHECK(timeout >= 0);

    if (eintr_forever_enabled) {
        CHECK(poll_calls < 100);
        usleep(50000);
        errno = EINTR;
        return -1;
    }

    if (!eintr_injected) {
        eintr_injected = 1;
        errno = EINTR;
        return -1;
    }

    if (poll_failure_enabled) {
        errno = EINVAL;
        return -1;
    }

    if (poll_timeout_enabled) {
        /* Keep the kernel's argument validation (e.g. nfds > limit). */
        if (__real_poll(fds, nfds, 0) < 0)
            return -1;

        return 0;
    }

    if (poll_nval_enabled || poll_err_enabled || poll_hup_enabled) {
        for (nfds_t i = 0; i < nfds; i++) {
            if (fds[i].fd == -1)
                continue;

            if (poll_nval_enabled) {
                /* Invalidate it behind the scanner's back. */
                release_fd(fds[i].fd);
                __real_close(fds[i].fd);
                fds[i].revents = POLLNVAL;
            } else if (poll_err_enabled) {
                fds[i].revents = POLLERR;
            } else {
                fds[i].revents = POLLHUP;
            }

            return 1;
        }
    }

    if (getsockopt_failure_enabled) {
        for (nfds_t i = 0; i < nfds; i++) {
            if (fds[i].fd != -1) {
                fds[i].revents = POLLOUT;
                return 1;
            }
        }
    }

    return __real_poll(fds, nfds, timeout);
}

int __wrap_socket(int domain, int type, int protocol)
{
    socket_calls++;

    if (socket_failure_enabled) {
        errno = EMFILE;
        return -1;
    }

    if (socket_failure_once_enabled && socket_calls == 2) {
        socket_failure_once_enabled = 0;
        errno = EMFILE;
        return -1;
    }

    int fd = __real_socket(domain, type, protocol);

    if (tracking && fd >= 0 && fd < 65536) {
        scanner_owns[fd] = 1;
        live_fds++;
    }

    return fd;
}

int __wrap_connect(int sockfd, const struct sockaddr *addr,
                   socklen_t addrlen)
{
    if (connect_immediate_enabled)
        return 0;

    if (connect_pending_enabled) {
        errno = EINPROGRESS;
        return -1;
    }

    if (unreachable_enabled) {
        /* One connection stays pending, the rest fail at once. */
        errno = connect_calls++ == 0 ? EINPROGRESS : ENETUNREACH;
        return -1;
    }

    if (self_connect_enabled) {
        /* Force source port == destination port. */
        CHECK(bind(sockfd, addr, addrlen) == 0);
        return __real_connect(sockfd, addr, addrlen);
    }

    if (eintr_forever_enabled || getsockopt_failure_enabled ||
        poll_nval_enabled || poll_err_enabled || poll_hup_enabled ||
        poll_timeout_enabled) {
        errno = EINPROGRESS;
        return -1;
    }

    return __real_connect(sockfd, addr, addrlen);
}

int __wrap_getsockopt(int sockfd, int level, int optname,
                      void *optval, socklen_t *optlen)
{
    getsockopt_calls++;

    if (getsockopt_failure_enabled) {
        errno = EIO;
        return -1;
    }

    if (poll_err_enabled || poll_hup_enabled) {
        if (*optlen < sizeof(int)) {
            errno = EINVAL;
            return -1;
        }

        *(int *)optval = EIO;
        *optlen = sizeof(int);
        return 0;
    }

    return __real_getsockopt(sockfd, level, optname, optval, optlen);
}

static int port_is_available(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd != -1);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);

    int result = bind(fd, (struct sockaddr *)&addr, sizeof addr);

    close(fd);
    return result == 0;
}

static int find_range(int open_port, int *start, int *end)
{
    for (int offset = -2; offset <= 0; offset++) {
        int first = open_port + offset;
        int last = first + 2;

        if (first < 1 || last > 65535)
            continue;

        int valid = 1;

        for (int port = first; port <= last; port++) {
            if (port != open_port && !port_is_available(port)) {
                valid = 0;
                break;
            }
        }

        if (valid) {
            *start = first;
            *end = last;
            return 0;
        }
    }

    return -1;
}

static int find_closed_range(int open_port, int *start, int *end)
{
    for (int offset = 1; offset <= 65533; offset++) {
        int first = ((open_port - 1 + offset) % 65535) + 1;
        int last = first + 1;

        if (last > 65535)
            continue;

        if (first == open_port || last == open_port)
            continue;

        if (port_is_available(first) && port_is_available(last)) {
            *start = first;
            *end = last;
            return 0;
        }
    }

    return -1;
}

static void capture_scan_batch(struct in_addr target, int start, int end,
                               int batch, char *output, size_t output_size)
{
    int pipefd[2];
    CHECK(pipe(pipefd) == 0);

    int saved_stdout = dup(STDOUT_FILENO);
    CHECK(saved_stdout != -1);

    fflush(stdout);

    CHECK(dup2(pipefd[1], STDOUT_FILENO) != -1);
    close(pipefd[1]);

    max_nfds = 0;
    tracking = 1;
    scan_status = scan_ports(target, start, end, batch);
    tracking = 0;

    CHECK(live_fds == 0);
    CHECK(bad_closes == 0);

    fflush(stdout);

    CHECK(dup2(saved_stdout, STDOUT_FILENO) != -1);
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
            CHECK(0 && "Failed to read scanner output");
        }
    }

    close(pipefd[0]);

    CHECK(total > 0);
    output[total] = '\0';
}

static void capture_scan(struct in_addr target, int start, int end,
                         char *output, size_t output_size)
{
    capture_scan_batch(target, start, end, 2, output, output_size);
}

int main(void)
{
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(server_fd != -1);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    CHECK(bind(server_fd, (struct sockaddr *)&addr, sizeof addr) == 0);
    CHECK(listen(server_fd, 1) == 0);

    socklen_t addr_len = sizeof addr;
    CHECK(getsockname(server_fd, (struct sockaddr *)&addr, &addr_len) == 0);

    int open_port = ntohs(addr.sin_port);

    int start;
    int end;

    CHECK(find_range(open_port, &start, &end) == 0);

    struct in_addr target;
    CHECK(inet_pton(AF_INET, "127.0.0.1", &target) == 1);

    char open_output[OUTPUT_SIZE] = {0};

    capture_scan(target, start, end, open_output, sizeof open_output);

    char expected_open[64];
    snprintf(expected_open, sizeof expected_open,
             "%d/tcp OPEN", open_port);

    CHECK(strstr(open_output, expected_open) != NULL);
    CHECK(strstr(open_output, "Closed: 2") != NULL);
    CHECK(strstr(open_output, "Filtered: 0") != NULL);

    CHECK(eintr_injected == 1);
    CHECK(poll_calls >= 2);

    int closed_start;
    int closed_end;

    CHECK(find_closed_range(open_port, &closed_start, &closed_end) == 0);

    char closed_output[OUTPUT_SIZE] = {0};

    capture_scan(target, closed_start, closed_end,
                 closed_output, sizeof closed_output);

    CHECK(strstr(closed_output, "OPEN") == NULL);
    CHECK(strstr(closed_output, "Closed: 2") != NULL);
    CHECK(strstr(closed_output, "Filtered: 0") != NULL);

    char error_output[OUTPUT_SIZE] = {0};

    socket_failure_enabled = 1;
    capture_scan(target, 1, 1, error_output, sizeof error_output);
    socket_failure_enabled = 0;

    char expected_error[128];
    snprintf(expected_error, sizeof expected_error,
             "1/tcp ERROR (%s)", strerror(EMFILE));

    CHECK(strstr(error_output, expected_error) != NULL);
    CHECK(strstr(error_output, "Closed: 0") != NULL);
    CHECK(strstr(error_output, "Filtered: 0") != NULL);

    /*
     * A pending connection followed by EMFILE must not lose the
     * unprocessed port. The scanner must finish the first connection,
     * close its descriptor, and retry the remaining port.
     */
    char recovery_output[OUTPUT_SIZE] = {0};

    socket_calls = 0;
    socket_failure_once_enabled = 1;
    connect_pending_enabled = 1;
    poll_timeout_enabled = 1;

    capture_scan_batch(target, 1, 2, 2,
                       recovery_output, sizeof recovery_output);

    poll_timeout_enabled = 0;
    connect_pending_enabled = 0;

    CHECK(strstr(recovery_output, "ERROR") == NULL);
    CHECK(strstr(recovery_output, "Closed: 0") != NULL);
    CHECK(strstr(recovery_output, "Filtered: 2") != NULL);
    CHECK(socket_calls == 3);
    CHECK(scan_status == 0);

    /*
     * A clock failure while calculating the initial deadline must
     * report an error and close every pending descriptor.
     */
    char clock_initial_error_output[OUTPUT_SIZE] = {0};

    clock_calls = 0;
    clock_failure_at_call = 1;
    clock_failure_enabled = 1;
    connect_pending_enabled = 1;

    capture_scan_batch(target, 1, 2, 2,
                       clock_initial_error_output,
                       sizeof clock_initial_error_output);

    clock_failure_enabled = 0;
    connect_pending_enabled = 0;

    CHECK(strstr(clock_initial_error_output,
                 "ERROR (Input/output error)") != NULL);
    CHECK(strstr(clock_initial_error_output, "Closed: 0") != NULL);
    CHECK(strstr(clock_initial_error_output, "Filtered: 0") != NULL);
    CHECK(scan_status == -1);

    /*
     * A clock failure while checking the deadline must also report
     * an error and close every pending descriptor.
     */
    char clock_loop_error_output[OUTPUT_SIZE] = {0};

    clock_calls = 0;
    clock_failure_at_call = 2;
    clock_failure_enabled = 1;
    connect_pending_enabled = 1;

    capture_scan_batch(target, 1, 2, 2,
                       clock_loop_error_output,
                       sizeof clock_loop_error_output);

    clock_failure_enabled = 0;
    connect_pending_enabled = 0;

    CHECK(strstr(clock_loop_error_output,
                 "ERROR (Input/output error)") != NULL);
    CHECK(strstr(clock_loop_error_output, "Closed: 0") != NULL);
    CHECK(strstr(clock_loop_error_output, "Filtered: 0") != NULL);
    CHECK(scan_status == -1);

    char poll_error_output[OUTPUT_SIZE] = {0};

    poll_failure_enabled = 1;
    capture_scan(target, open_port, open_port,
                 poll_error_output, sizeof poll_error_output);
    poll_failure_enabled = 0;

    char expected_poll_error[128];
    snprintf(expected_poll_error, sizeof expected_poll_error,
             "%d/tcp ERROR (%s)", open_port, strerror(EINVAL));

    CHECK(strstr(poll_error_output, expected_poll_error) != NULL);
    CHECK(strstr(poll_error_output, "Closed: 0") != NULL);
    CHECK(strstr(poll_error_output, "Filtered: 0") != NULL);

    char getsockopt_error_output[OUTPUT_SIZE] = {0};

    getsockopt_failure_enabled = 1;
    capture_scan(target, open_port, open_port,
                 getsockopt_error_output, sizeof getsockopt_error_output);
    getsockopt_failure_enabled = 0;

    char expected_getsockopt_error[128];
    snprintf(expected_getsockopt_error, sizeof expected_getsockopt_error,
             "%d/tcp ERROR (%s)", open_port, strerror(EIO));

    CHECK(strstr(getsockopt_error_output,
                 expected_getsockopt_error) != NULL);
    CHECK(strstr(getsockopt_error_output, "Closed: 0") != NULL);
    CHECK(strstr(getsockopt_error_output, "Filtered: 0") != NULL);

    char poll_nval_output[OUTPUT_SIZE] = {0};

    getsockopt_calls = 0;
    poll_nval_enabled = 1;

    capture_scan(target, open_port, open_port,
                 poll_nval_output, sizeof poll_nval_output);

    poll_nval_enabled = 0;

    char expected_nval_error[128];
    snprintf(expected_nval_error, sizeof expected_nval_error,
             "%d/tcp ERROR (%s)", open_port, strerror(EBADF));

    CHECK(strstr(poll_nval_output, expected_nval_error) != NULL);
    CHECK(strstr(poll_nval_output, "Closed: 0") != NULL);
    CHECK(strstr(poll_nval_output, "Filtered: 0") != NULL);
    CHECK(getsockopt_calls == 0);

    char poll_err_output[OUTPUT_SIZE] = {0};

    getsockopt_calls = 0;
    poll_err_enabled = 1;

    capture_scan(target, open_port, open_port,
                 poll_err_output, sizeof poll_err_output);

    poll_err_enabled = 0;

    char expected_poll_err[128];
    snprintf(expected_poll_err, sizeof expected_poll_err,
             "%d/tcp ERROR (%s)", open_port, strerror(EIO));

    CHECK(strstr(poll_err_output, expected_poll_err) != NULL);
    CHECK(strstr(poll_err_output, "Closed: 0") != NULL);
    CHECK(strstr(poll_err_output, "Filtered: 0") != NULL);
    CHECK(getsockopt_calls == 1);

    char poll_hup_output[OUTPUT_SIZE] = {0};

    getsockopt_calls = 0;
    poll_hup_enabled = 1;

    capture_scan(target, open_port, open_port,
                 poll_hup_output, sizeof poll_hup_output);

    poll_hup_enabled = 0;

    char expected_poll_hup[128];
    snprintf(expected_poll_hup, sizeof expected_poll_hup,
             "%d/tcp ERROR (%s)", open_port, strerror(EIO));

    CHECK(strstr(poll_hup_output, expected_poll_hup) != NULL);
    CHECK(strstr(poll_hup_output, "Closed: 0") != NULL);
    CHECK(strstr(poll_hup_output, "Filtered: 0") != NULL);
    CHECK(getsockopt_calls == 1);

    char poll_timeout_output[OUTPUT_SIZE] = {0};

    getsockopt_calls = 0;
    poll_timeout_enabled = 1;

    capture_scan(target, open_port, open_port,
                 poll_timeout_output, sizeof poll_timeout_output);

    poll_timeout_enabled = 0;

    CHECK(strstr(poll_timeout_output, "ERROR") == NULL);
    CHECK(strstr(poll_timeout_output, "Closed: 0") != NULL);
    CHECK(strstr(poll_timeout_output, "Filtered: 1") != NULL);
    CHECK(getsockopt_calls == 0);

    char output[OUTPUT_SIZE] = {0};
    int free_start;
    int free_end;

    CHECK(find_closed_range(open_port, &free_start, &free_end) == 0);

    /* Self-connect must not be reported as an open port. */
    self_connect_enabled = 1;
    capture_scan(target, free_start, free_start, output, sizeof output);
    self_connect_enabled = 0;

    CHECK(strstr(output, "OPEN") == NULL);
    CHECK(strstr(output, "Closed: 1") != NULL);
    CHECK(scan_status == 0);

    /* Immediate connect() success closes its descriptor. */
    connect_immediate_enabled = 1;
    capture_scan(target, free_start, free_start, output, sizeof output);
    connect_immediate_enabled = 0;

    CHECK(strstr(output, "OPEN") != NULL);
    CHECK(scan_status == 0);

    /* Concurrency limit is respected across batches. */
    poll_timeout_enabled = 1;
    capture_scan_batch(target, 1, 5, 2, output, sizeof output);
    poll_timeout_enabled = 0;

    CHECK(max_nfds == 2);
    CHECK(strstr(output, "Filtered: 5") != NULL);

    /* The deadline holds even if poll() is interrupted repeatedly. */
    poll_calls = 0;
    eintr_forever_enabled = 1;
    capture_scan(target, free_start, free_start, output, sizeof output);
    eintr_forever_enabled = 0;

    CHECK(strstr(output, "Filtered: 1") != NULL);

    /* Concurrency above the descriptor limit still scans every port. */
    struct rlimit saved;
    CHECK(getrlimit(RLIMIT_NOFILE, &saved) == 0);

    struct rlimit low = saved;
    low.rlim_cur = 32;
    CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0);

    capture_scan_batch(target, 1, 200, 4096, output, sizeof output);
    CHECK(strstr(output, "ERROR") == NULL);
    CHECK(scan_status == 0);

    poll_timeout_enabled = 1;
    capture_scan_batch(target, 1, 100, 4096, output, sizeof output);
    poll_timeout_enabled = 0;

    CHECK(strstr(output, "ERROR") == NULL);
    CHECK(strstr(output, "Filtered: 100") != NULL);

    /* Immediate failures must not push poll() past the descriptor limit. */
    unreachable_enabled = 1;
    poll_timeout_enabled = 1;
    capture_scan_batch(target, 1, 40, 4096, output, sizeof output);
    poll_timeout_enabled = 0;
    unreachable_enabled = 0;

    /* Immediate errors are reported and make the scan incomplete. */
    CHECK(strstr(output, strerror(ENETUNREACH)) != NULL);
    CHECK(strstr(output, "Closed: 0\n") != NULL);
    CHECK(strstr(output, "Filtered: 1\n") != NULL);
    CHECK(scan_status == -1);

    CHECK(setrlimit(RLIMIT_NOFILE, &saved) == 0);

    /* Incomplete scans and invalid arguments are reported to the caller. */
    socket_failure_enabled = 1;
    capture_scan(target, 1, 1, output, sizeof output);
    socket_failure_enabled = 0;
    CHECK(scan_status == -1);

    CHECK(scan_ports(target, 1, 1, 0) == -1);
    CHECK(scan_ports(target, 1, 1, SCANNER_MAX_BATCH + 1) == -1);
    CHECK(scan_ports(target, 0, 1, 1) == -1);
    CHECK(scan_ports(target, 1, 65536, 1) == -1);
    CHECK(scan_ports(target, 2, 1, 1) == -1);

    printf("Open and closed port test:\n%s", open_output);
    printf("\nAll-closed port test:\n%s", closed_output);
    printf("\nSocket failure test:\n%s", error_output);
    printf("\nEMFILE recovery test:\n%s", recovery_output);
    printf("\nClock initial failure test:\n%s",
           clock_initial_error_output);
    printf("\nClock loop failure test:\n%s",
           clock_loop_error_output);
    printf("\nUnexpected poll failure test:\n%s", poll_error_output);
    printf("\nUnexpected getsockopt failure test:\n%s",
           getsockopt_error_output);
    printf("\nPOLLNVAL test:\n%s", poll_nval_output);
    printf("\nPOLLERR test:\n%s", poll_err_output);
    printf("\nPOLLHUP test:\n%s", poll_hup_output);
    printf("\nPoll timeout test:\n%s", poll_timeout_output);

    printf("\nEINTR was simulated and handled correctly.\n");
    printf("Three-port range with concurrency 2 was tested.\n");
    printf("Two consecutive closed ports were tested.\n");
    printf("Socket failure (EMFILE) was tested.\n");
    printf("EMFILE recovery with a pending connection was tested.\n");
    printf("Initial clock_gettime failure was tested.\n");
    printf("Loop clock_gettime failure was tested.\n");
    printf("Unexpected poll failure (EINVAL) was tested.\n");
    printf("Unexpected getsockopt failure (EIO) was tested.\n");
    printf("POLLNVAL handling was tested.\n");
    printf("POLLERR handling was tested.\n");
    printf("POLLHUP handling was tested.\n");
    printf("Poll timeout handling was tested.\n");

    close(server_fd);

    printf("\nAll scanner integration tests passed!\n");

    return 0;
}
