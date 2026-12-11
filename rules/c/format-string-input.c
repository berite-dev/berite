#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <sys/socket.h>

static void serve(int fd) {
  char req[256];
  recv(fd, req, sizeof req - 1, 0);
  // ruleid: berite.c.format-string-input
  syslog(LOG_INFO, req);
  // ruleid: berite.c.format-string-input
  fprintf(stderr, req);
  // ok: berite.c.format-string-input
  syslog(LOG_INFO, "request: %s", req);
}

int main(int argc, char *argv[]) {
  // ruleid: berite.c.format-string-input
  printf(argv[1]);
  char out[128];
  // ruleid: berite.c.format-string-input
  snprintf(out, sizeof out, getenv("GREETING"));
  // ok: berite.c.format-string-input
  printf("%s\n", argv[1]);
  // ok: berite.c.format-string-input
  snprintf(out, sizeof out, "%s", getenv("GREETING"));
  // ok: berite.c.format-string-input
  fprintf(stderr, "usage: %s file\n", argv[0]);
  serve(0);
  return 0;
}
