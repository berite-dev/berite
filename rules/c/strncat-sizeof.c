#include <string.h>

void join(const char *a, const char *b) {
  char path[128] = "";
  // ruleid: berite.c.strncat-sizeof
  strncat(path, a, sizeof(path));
  // ruleid: berite.c.strncat-sizeof
  strncat(path, b, sizeof path);
  // ruleid: berite.c.strncat-sizeof
  strncat(path, b, sizeof(path) - strlen(path));
  // ok: berite.c.strncat-sizeof
  strncat(path, b, sizeof(path) - strlen(path) - 1);
  // ok: berite.c.strncat-sizeof
  strncat(path, "/", 1);
}
