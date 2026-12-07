CC        = gcc
CFLAGS    = -Wall -Wextra -O2 -std=c11
LDFLAGS   = -lpcap
TARGET    = router-guard
SRCS      = src/main.c src/dispatch.c src/dns.c src/domainlist.c src/http.c src/tls.c
TEST_DNS  = tests/test_dns
TEST_DOM  = tests/test_domainlist
TEST_HTTP = tests/test_http
TEST_TLS  = tests/test_tls

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

test: $(TEST_DNS) $(TEST_DOM) $(TEST_HTTP) $(TEST_TLS)
	./$(TEST_DNS)
	./$(TEST_DOM)
	./$(TEST_HTTP)
	./$(TEST_TLS)

$(TEST_DNS): tests/test_dns.c src/dns.c src/dns.h src/dispatch.h src/domainlist.c src/domainlist.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_DNS) tests/test_dns.c src/dns.c src/domainlist.c $(LDFLAGS)

$(TEST_DOM): tests/test_domainlist.c src/domainlist.c src/domainlist.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_DOM) tests/test_domainlist.c src/domainlist.c

$(TEST_HTTP): tests/test_http.c src/http.c src/http.h src/dispatch.h src/domainlist.c src/domainlist.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_HTTP) tests/test_http.c src/http.c src/domainlist.c

$(TEST_TLS): tests/test_tls.c src/tls.c src/tls.h src/dispatch.h src/domainlist.c src/domainlist.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_TLS) tests/test_tls.c src/tls.c src/domainlist.c

clean:
	rm -f $(TARGET) $(TEST_DNS) $(TEST_DOM) $(TEST_HTTP) $(TEST_TLS)

.PHONY: clean test
