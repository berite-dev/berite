#include <sys/stat.h>

void setup(const char *sock, int fd) {
  // ruleid: berite.c.world-writable-chmod
  chmod(sock, 0777);
  // ruleid: berite.c.world-writable-chmod
  fchmod(fd, 0666);
  // ruleid: berite.c.world-writable-chmod
  chmod("/var/run/app", S_IRWXU | S_IRWXG | S_IRWXO);
  // ruleid: berite.c.world-writable-chmod
  chmod(sock, S_IRUSR | S_IWUSR | S_IWOTH);
  // ok: berite.c.world-writable-chmod
  chmod(sock, 0755);
  // ok: berite.c.world-writable-chmod
  chmod(sock, 0644);
  // ok: berite.c.world-writable-chmod
  fchmod(fd, S_IRUSR | S_IWUSR | S_IRGRP);
  // ok: berite.c.world-writable-chmod
  chmod(sock, 01775);
}
