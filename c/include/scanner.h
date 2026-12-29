#ifndef AEGIS_SCANNER_H
#define AEGIS_SCANNER_H

#include <netinet/in.h>

#define SCANNER_MAX_BATCH 4096

/*
 * Returns 0 if every port was classified, or -1 on invalid arguments or if
 * any port could not be checked.
 */
int scan_ports(struct in_addr address, int start, int end, int batch);

#endif
