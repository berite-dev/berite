#include <libintl.h>
#include <stdio.h>
#include <syslog.h>

#define BANNER "app 1.0\n"
#define _(s) gettext(s)

void report(const char *msg, const char *path) {
  char out[256];
  // ruleid: berite.c.format-string-variable
  printf(msg);
  // ruleid: berite.c.format-string-variable
  fprintf(stderr, path);
  // ruleid: berite.c.format-string-variable
  syslog(LOG_ERR, msg);
  // ruleid: berite.c.format-string-variable
  snprintf(out, sizeof out, msg);
  // ok: berite.c.format-string-variable
  printf("%s", msg);
  // ok: berite.c.format-string-variable
  printf("done\n");
  // ok: berite.c.format-string-variable
  printf(BANNER);
  // ok: berite.c.format-string-variable
  printf(_("Usage: app [options]\n"));
  // ok: berite.c.format-string-variable
  fprintf(stderr, "cannot open %s\n", path);
  // ok: berite.c.format-string-variable
  fputs(msg, stdout);
}

// request data is format-string-input's finding; a value from elsewhere in the same function is still this rule's
void log_request(int fd, const char *note) {
  char req[256];
  recv(fd, req, sizeof req - 1, 0);
  // ok: berite.c.format-string-variable
  syslog(LOG_INFO, req);
  // ruleid: berite.c.format-string-variable
  syslog(LOG_INFO, note);
  // ruleid: berite.c.format-string-variable
  snprintf(req, sizeof req, note);
}
