#include "parser.h"
#include "scanner.h"

#include <arpa/inet.h>
#include <stdio.h>

#define DEFAULT_BATCH 100

int main(int argc, char *argv[])
{
    if (argc != 3 && argc != 4) {
        fprintf(stderr,
                "usage: %s <ipv4> <start-end> [concurrency]\n",
                argv[0]);
        return 2;
    }

    int start;
    int end;

    if (parse_range(argv[2], &start, &end) != 0) {
        fprintf(stderr, "invalid port range: %s\n", argv[2]);
        return 2;
    }

    int batch = DEFAULT_BATCH;

    if (argc == 4) {
        long value;

        if (parse_number(argv[3], 1, SCANNER_MAX_BATCH, &value) != 0) {
            fprintf(stderr, "invalid concurrency (1-%d)\n",
                    SCANNER_MAX_BATCH);
            return 2;
        }

        batch = (int)value;
    }

    struct in_addr address;

    if (inet_pton(AF_INET, argv[1], &address) != 1) {
        fprintf(stderr, "invalid IP: %s\n", argv[1]);
        return 2;
    }

    int status = scan_ports(address, start, end, batch) == 0 ? 0 : 1;

    /* Buffered output can fail late, so flush before reporting success. */
    if (fflush(stdout) == EOF || ferror(stdout)) {
        fprintf(stderr, "error: failed to write output\n");
        return 1;
    }

    return status;
}
