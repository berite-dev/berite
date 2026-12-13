#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define DEFAULT_DIR "/var/lib/app"

void set_name(const char *name) {
  char buf[64];
  // ruleid: berite.c.unbounded-copy
  strcpy(buf, name);
  // ruleid: berite.c.unbounded-copy
  strcat(buf, name);
}

void label(const char *who, int n) {
  char out[32];
  // ruleid: berite.c.unbounded-copy
  sprintf(out, "user %s has %d items", who, n);
  // ok: berite.c.unbounded-copy
  sprintf(out, "%d items", n);
  // ok: berite.c.unbounded-copy
  sprintf(out, "user %.16s", who);
  // ok: berite.c.unbounded-copy
  snprintf(out, sizeof out, "user %s", who);
}

void log_line(const char *fmt, ...) {
  char line[256];
  va_list ap;
  va_start(ap, fmt);
  // ruleid: berite.c.unbounded-copy
  vsprintf(line, fmt, ap);
  va_end(ap);
}

void checked(const char *name) {
  char buf[64];
  if (strlen(name) >= sizeof buf)
    return;
  // ok: berite.c.unbounded-copy
  strcpy(buf, name);
}

void checked_block(const char *name) {
  char buf[64];
  if (strlen(name) < sizeof buf) {
    // ok: berite.c.unbounded-copy
    strcpy(buf, name);
  }
}

void constants(void) {
  char dir[128] = "";
  // ok: berite.c.unbounded-copy
  strcpy(dir, DEFAULT_DIR);
  // ok: berite.c.unbounded-copy
  strcat(dir, "/cache");
}

void heap(char *dst, const char *src) {
  // ok: berite.c.unbounded-copy
  strcpy(dst, src);
}

// request data is buffer-copy-input's finding; a value from elsewhere in the same function is still this rule's
void tag(const char *given) {
  char buf[64];
  const char *user = getenv("USER");
  // ok: berite.c.unbounded-copy
  strcpy(buf, user);
  // ruleid: berite.c.unbounded-copy
  strcat(buf, given);
}
