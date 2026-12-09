#pragma once

#include <poll.h>

/* Maximum number of pollfds the alert module may need.
   Sized for one fd per in-flight transfer plus a small margin. */
#define ALERT_MAX_POLLFDS 192

/* Initialise the alert system.  Must be called before any enqueue.
     url          - HTTP endpoint for JSON alerts (POST)
     dedupe_secs  - suppress duplicate (client_ip, domain, source) alerts
                    for this long (each protocol has its own window)
   Returns 0 on success, -1 on error. */
int alert_init(const char *url, int dedupe_secs);

/* 1 once alert_init has been called, 0 otherwise. */
int alert_is_active(void);

/* Build and submit an alert.  Returns 1 if accepted (either sent to the
   multi handle or suppressed by dedupe); 0 if dropped (not active, out of
   memory, or in-flight cap reached).  Drops are counted. */
int alert_enqueue(const char *client_ip, const char *client_mac,
                  const char *domain,    const char *source);

/* Fill `fds` with the sockets curl currently wants to watch.
   Caller must provide space for ALERT_MAX_POLLFDS entries.
   Returns the number of entries written. */
int alert_prepare_poll(struct pollfd *fds);

/* Milliseconds until curl's next timer, or -1 if no timer is pending. */
long alert_poll_timeout_ms(void);

/* Drive curl's state machine after poll() has returned.
   Pass the subarray of pollfds the alert module filled via
   alert_prepare_poll and the count it returned. */
void alert_handle_events(struct pollfd *fds, int nfds);

/* Number of outstanding transfers (not yet reaped). */
int alert_inflight(void);

/* Drain in-flight transfers (bounded grace period), then clean up. */
void alert_stop(void);

/* Cumulative success / drop counters. */
void alert_get_stats(long *sent, long *dropped);

/* Number of alerts silently suppressed by the dedupe window. */
long alert_suppressed(void);
