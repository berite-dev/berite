#include <stdio.h>

int main(void) {
  char user[32], host[64];
  int port;
  // ruleid: berite.c.scanf-unbounded
  scanf("%s", user);
  // ruleid: berite.c.scanf-unbounded
  fscanf(stdin, "%d %s", &port, host);
  // ruleid: berite.c.scanf-unbounded
  sscanf("a=b", "%[^=]=%31s", user, host);
  // ok: berite.c.scanf-unbounded
  scanf("%31s", user);
  // ok: berite.c.scanf-unbounded
  sscanf("x:1", "%63[^:]:%d", host, &port);
  // ok: berite.c.scanf-unbounded
  scanf("%d", &port);
  // ok: berite.c.scanf-unbounded
  scanf("%*s %31s", user);
  // ok: berite.c.scanf-unbounded
  scanf("100%%s %d", &port);
  return 0;
}
