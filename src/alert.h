#pragma once

/* Initialise the alert system. Must be called before alert_start().
   url          - HTTP endpoint to POST JSON alerts to
   dedupe_secs  - suppress duplicate (client_ip, domain) alerts for this long
   Returns 0 on success, -1 on error. */
int alert_init(const char *url, int dedupe_secs);

/* Start the background sender thread. */
int alert_start(void);

/* Returns 1 if alert_init has been called (i.e. -u was supplied). */
int alert_is_active(void);

/* Enqueue an alert (called from the capture thread).
   Returns 1 if enqueued, 0 if dropped because the queue was full. */
int alert_enqueue(const char *client_ip, const char *client_mac,
                  const char *domain,    const char *source);

/* Drain the queue, stop the sender thread, and clean up. */
void alert_stop(void);

/* Return cumulative sent/dropped counters (thread-safe). */
void alert_get_stats(long *sent, long *dropped);
