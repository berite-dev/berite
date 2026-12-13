#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

struct msg {
  uint16_t len;
  char data[256];
};

static void echo(int fd) {
  unsigned char buf[1024];
  char out[256];
  recv(fd, buf, sizeof buf, 0);
  uint16_t n = ntohs(*(uint16_t *)buf);
  // ruleid: berite.c.memcpy-input-length
  memcpy(out, buf + 2, n);
}

static void echo_checked(int fd) {
  unsigned char buf[1024];
  char out[256];
  recv(fd, buf, sizeof buf, 0);
  uint16_t n = ntohs(*(uint16_t *)buf);
  if (n > sizeof out)
    return;
  // ok: berite.c.memcpy-input-length
  memcpy(out, buf + 2, n);
}

static void parse(int fd) {
  struct msg m;
  char name[32];
  read(fd, &m, sizeof m);
  size_t len = m.len;
  // ruleid: berite.c.memcpy-input-length
  strncpy(name, m.data, len);
  // ok: berite.c.memcpy-input-length
  strncpy(name, m.data, sizeof name - 1);
  // ok: berite.c.memcpy-input-length
  memcpy(name, m.data, MIN(len, sizeof name));
}

static void relay(int fd) {
  char buf[512];
  char small[64];
  ssize_t n = read(fd, buf, sizeof buf);
  // ruleid: berite.c.memcpy-input-length
  memcpy(small, buf, n);
}

int main(int argc, char **argv) {
  char out[64];
  // ok: berite.c.memcpy-input-length
  memcpy(out, argv[1], strlen(argv[1]) + 1);
  echo(0);
  echo_checked(0);
  parse(0);
  return 0;
}
