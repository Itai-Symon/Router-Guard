#pragma once

/* Load domain watchlist from a file (one domain per line; # = comment).
   Returns number of domains loaded, or -1 on error. */
int  domainlist_load(const char *path);

/* Returns 1 if domain or any parent domain is in the list, 0 otherwise.
   e.g. "sub.example.com" matches if "example.com" is in the list. */
int  domainlist_match(const char *domain);

/* Returns 1 if a list was loaded via domainlist_load, 0 otherwise.
   Used to distinguish "no list loaded" (print everything) from
   "list loaded but empty" (print nothing). */
int  domainlist_is_active(void);

/* Free all allocated memory. Call at shutdown. */
void domainlist_free(void);
