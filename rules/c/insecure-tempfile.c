#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
  char name[L_tmpnam];
  // ruleid: berite.c.insecure-tempfile
  tmpnam(name);
  FILE *f = fopen(name, "w");
  char tmpl[] = "/tmp/app.XXXXXX";
  // ruleid: berite.c.insecure-tempfile
  mktemp(tmpl);
  // ruleid: berite.c.insecure-tempfile
  char *p = tempnam("/tmp", "app");
  char safe[] = "/tmp/app.XXXXXX";
  // ok: berite.c.insecure-tempfile
  int fd = mkstemp(safe);
  // ok: berite.c.insecure-tempfile
  FILE *t = tmpfile();
  fclose(f);
  fclose(t);
  close(fd);
  free(p);
  return 0;
}
