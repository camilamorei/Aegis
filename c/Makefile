CC = gcc
CFLAGS = -Wall -Wextra -Wpedantic -std=c11 -D_DEFAULT_SOURCE
CPPFLAGS = -Iinclude

TARGET = port
TEST_PARSER = /tmp/aegis-test-parser
TEST_SCANNER = /tmp/aegis-test-scanner

SOURCES = src/main.c src/parser.c src/scanner.c
TEST_PARSER_SOURCES = tests/test_parser.c src/parser.c
TEST_SCANNER_SOURCES = tests/test_scanner.c src/scanner.c

.PHONY: all test clean

all: $(TARGET)

$(TARGET): $(SOURCES) include/parser.h include/scanner.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $(TARGET)

$(TEST_PARSER): $(TEST_PARSER_SOURCES) include/parser.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(TEST_PARSER_SOURCES) -o $(TEST_PARSER)

$(TEST_SCANNER): $(TEST_SCANNER_SOURCES) include/scanner.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(TEST_SCANNER_SOURCES) \
		-Wl,--wrap=poll \
		-Wl,--wrap=socket \
		-Wl,--wrap=connect \
		-Wl,--wrap=getsockopt \
		-Wl,--wrap=close \
		-Wl,--wrap=clock_gettime \
		-o $(TEST_SCANNER)

test: $(TARGET) $(TEST_PARSER) $(TEST_SCANNER)
	./tests/test_cli.sh
	$(TEST_PARSER)
	$(TEST_SCANNER)

clean:
	rm -f $(TARGET) $(TEST_PARSER) $(TEST_SCANNER)
