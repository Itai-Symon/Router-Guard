CC       = gcc
CFLAGS   = -Wall -Wextra -O2 -std=c11
LDFLAGS  = -lpcap
TARGET   = router-guard
SRCS     = src/main.c src/dispatch.c src/dns.c
TEST_BIN = tests/test_dns

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): tests/test_dns.c src/dns.c src/dns.h src/dispatch.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_BIN) tests/test_dns.c src/dns.c $(LDFLAGS)

clean:
	rm -f $(TARGET) $(TEST_BIN)

.PHONY: clean test
