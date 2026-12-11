#include <stdio.h>

struct conn {
  char line[80];
};

int gets_line(struct conn *c);

int main(void) {
  char name[32];
  struct conn c;
  // ruleid: berite.c.gets
  gets(name);
  // ruleid: berite.c.gets
  if (gets(c.line) == NULL)
    return 1;
  // ok: berite.c.gets
  fgets(name, sizeof name, stdin);
  // ok: berite.c.gets
  gets_line(&c);
  return 0;
}
