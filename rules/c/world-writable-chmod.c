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

void copy_mode(int to, const char *name, int dir, struct stat st) {
  // ok: berite.c.world-writable-chmod
  fchmod(to, st.st_mode & 07777);
  // ok: berite.c.world-writable-chmod
  fchmodat(dir, name, st.st_mode & 07777, 0);
  // ok: berite.c.world-writable-chmod
  chmod(name, st.st_mode & ~S_IWOTH);
  // ruleid: berite.c.world-writable-chmod
  fchmodat(dir, name, 0666, 0);
  // ruleid: berite.c.world-writable-chmod
  fchmod(to, (st.st_mode & 0770) | S_IWOTH);
}
