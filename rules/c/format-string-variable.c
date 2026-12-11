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
