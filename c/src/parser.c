#include "parser.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

int parse_number(const char *str, long min, long max, long *result)
{
    if (str == NULL || result == NULL || min > max || *str == '\0')
        return -1;

    /* Accept decimal digits only. */
    for (const char *p = str; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return -1;
    }

    errno = 0;
    char *endptr;
    long value = strtol(str, &endptr, 10);

    if (errno == ERANGE || *endptr != '\0')
        return -1;

    if (value < min || value > max)
        return -1;

    *result = value;
    return 0;
}

int parse_range(const char *str, int *start, int *end)
{
    if (str == NULL || start == NULL || end == NULL)
        return -1;

    char *separator = strchr(str, '-');

    if (separator == NULL || separator == str || separator[1] == '\0')
        return -1;

    /* Reject ranges containing more than one separator. */
    if (strchr(separator + 1, '-') != NULL)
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
