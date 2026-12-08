CC        = gcc
CFLAGS    = -Wall -Wextra -O2 -std=c11
LDFLAGS   = -lpcap -lcurl
TARGET    = router-guard
SRCS      = src/main.c src/dispatch.c src/dns.c src/domainlist.c src/http.c src/tls.c src/alert.c
TEST_DNS   = tests/test_dns
TEST_DOM   = tests/test_domainlist
TEST_HTTP  = tests/test_http
TEST_TLS   = tests/test_tls
TEST_ALERT = tests/test_alert

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

test: $(TEST_DNS) $(TEST_DOM) $(TEST_HTTP) $(TEST_TLS) $(TEST_ALERT)
	./$(TEST_DNS)
	./$(TEST_DOM)
	./$(TEST_HTTP)
	./$(TEST_TLS)
	./$(TEST_ALERT)

$(TEST_DNS): tests/test_dns.c src/dns.c src/dns.h src/dispatch.h src/domainlist.c src/domainlist.h src/alert.c src/alert.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_DNS) tests/test_dns.c src/dns.c src/domainlist.c src/alert.c $(LDFLAGS)

$(TEST_DOM): tests/test_domainlist.c src/domainlist.c src/domainlist.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_DOM) tests/test_domainlist.c src/domainlist.c

$(TEST_HTTP): tests/test_http.c src/http.c src/http.h src/dispatch.h src/domainlist.c src/domainlist.h src/alert.c src/alert.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_HTTP) tests/test_http.c src/http.c src/domainlist.c src/alert.c $(LDFLAGS)

$(TEST_TLS): tests/test_tls.c src/tls.c src/tls.h src/dispatch.h src/domainlist.c src/domainlist.h src/alert.c src/alert.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_TLS) tests/test_tls.c src/tls.c src/domainlist.c src/alert.c $(LDFLAGS)

$(TEST_ALERT): tests/test_alert.c src/alert.c src/alert.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_ALERT) tests/test_alert.c src/alert.c $(LDFLAGS)

clean:
	rm -f $(TARGET) $(TEST_DNS) $(TEST_DOM) $(TEST_HTTP) $(TEST_TLS) $(TEST_ALERT)

# One-command demo: starts the backend and runs router-guard against the
# bundled sample pcap, so the dashboard shows alerts from all three sources.
demo:
	./scripts/demo.sh

.PHONY: clean test demo
