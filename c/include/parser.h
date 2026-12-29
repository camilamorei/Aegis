#ifndef AEGIS_PARSER_H
#define AEGIS_PARSER_H

int parse_number(const char *str, long min, long max, long *result);

int parse_range(const char *str, int *start, int *end);

#endif
