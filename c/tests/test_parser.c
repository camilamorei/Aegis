#include "parser.h"

#include <assert.h>
#include <stdio.h>

static void test_parse_number(void)
{
    long result;

    /* Valid numbers */
    assert(parse_number("80", 1, 65535, &result) == 0);
    assert(result == 80);

    assert(parse_number("1", 1, 65535, &result) == 0);
    assert(result == 1);

    assert(parse_number("65535", 1, 65535, &result) == 0);
    assert(result == 65535);

    /* Out-of-range and malformed numbers */
    assert(parse_number("0", 1, 65535, &result) == -1);
    assert(parse_number("65536", 1, 65535, &result) == -1);
    assert(parse_number("abc", 1, 65535, &result) == -1);
    assert(parse_number("80abc", 1, 65535, &result) == -1);
    assert(parse_number("", 1, 65535, &result) == -1);
    assert(parse_number("999999999999999999999999", 1, 65535,
                        &result) == -1);
    assert(parse_number("80", 100, 1, &result) == -1);

    /* Strict decimal format */
    assert(parse_number(" 80", 1, 65535, &result) == -1);
    assert(parse_number("80 ", 1, 65535, &result) == -1);
    assert(parse_number("+80", 1, 65535, &result) == -1);
    assert(parse_number("-80", 1, 65535, &result) == -1);

    /* Null pointers */
    assert(parse_number(NULL, 1, 65535, &result) == -1);
    assert(parse_number("80", 1, 65535, NULL) == -1);
}

static void test_parse_range(void)
{
    int start;
    int end;

    /* Valid ranges */
    assert(parse_range("1-1024", &start, &end) == 0);
    assert(start == 1);
    assert(end == 1024);

    assert(parse_range("80-80", &start, &end) == 0);
    assert(start == 80);
    assert(end == 80);

    assert(parse_range("1-65535", &start, &end) == 0);
    assert(start == 1);
    assert(end == 65535);

    /* Invalid ranges */
    assert(parse_range("0-100", &start, &end) == -1);
    assert(parse_range("1-65536", &start, &end) == -1);
    assert(parse_range("100-1", &start, &end) == -1);
    assert(parse_range("abc", &start, &end) == -1);
    assert(parse_range("1-100abc", &start, &end) == -1);
    assert(parse_range("1-", &start, &end) == -1);
    assert(parse_range("1-2-3", &start, &end) == -1);

    /* Strict decimal format */
    assert(parse_range(" 1-100", &start, &end) == -1);
    assert(parse_range("1- 100", &start, &end) == -1);
    assert(parse_range("1-+100", &start, &end) == -1);
    assert(parse_range("1--100", &start, &end) == -1);

    /* Oversized first number */
    assert(parse_range("12345678901234567890123456789012-80",
                       &start, &end) == -1);

    /* Null pointers */
    assert(parse_range(NULL, &start, &end) == -1);
    assert(parse_range("1-100", NULL, &end) == -1);
    assert(parse_range("1-100", &start, NULL) == -1);
}

int main(void)
{
    test_parse_number();
    test_parse_range();

    printf("All parser tests passed!\n");

    return 0;
}
