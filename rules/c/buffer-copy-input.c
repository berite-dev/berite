#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void greet(void) {
  char msg[64];
  const char *name = getenv("USER");
  // ruleid: berite.c.buffer-copy-input
  sprintf(msg, "Hello, %s!", name);
  puts(msg);
}

static int safe_copy(void) {
  char dst[32];
  const char *name = getenv("USER");
  if (strlen(name) >= sizeof dst)
    return -1;
  // ok: berite.c.buffer-copy-input
  strcpy(dst, name);
  return 0;
}

static char *dup_name(void) {
  const char *name = getenv("USER");
  char *d = malloc(strlen(name) + 1);
  // ok: berite.c.buffer-copy-input
  strcpy(d, name);
  return d;
}

int main(int argc, char **argv) {
  char path[256];
  // ruleid: berite.c.buffer-copy-input
  strcpy(path, getenv("HOME"));
  // ruleid: berite.c.buffer-copy-input
  strcat(path, argv[1]);
  greet();
  safe_copy();
  dup_name();

  char line[512], word[16];
  read(0, line, sizeof line);
  // ruleid: berite.c.buffer-copy-input
  strcpy(word, line);

  char tag[16];
  // ok: berite.c.buffer-copy-input
  sprintf(tag, "%.10s", argv[1]);
  // ok: berite.c.buffer-copy-input
  snprintf(tag, sizeof tag, "%s", argv[1]);
  // ok: berite.c.buffer-copy-input
  sprintf(tag, "%d", atoi(argv[1]));
  // ok: berite.c.buffer-copy-input
  strcpy(tag, "fixed");

  char joined[128] = "";
  for (int i = 2; i < argc; i++) {
    if (strlen(joined) + strlen(argv[i]) + 2 > sizeof joined)
      return 2;
    strcat(joined, " ");
    // ok: berite.c.buffer-copy-input
    strcat(joined, argv[i]);
  }
  char last[16] = "";
  if (strlen(last) + 2 > sizeof last)
    return 2;
  // ruleid: berite.c.buffer-copy-input
  strcat(last, argv[1]);
  return 0;
}
