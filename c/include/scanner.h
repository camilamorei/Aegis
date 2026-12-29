#ifndef AEGIS_SCANNER_H
#define AEGIS_SCANNER_H

#include <netinet/in.h>

void scan_ports(struct in_addr address, int start, int end, int batch);

#endif
