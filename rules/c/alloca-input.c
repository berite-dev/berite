#include <alloca.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void handle(int fd) {
  unsigned int len;
  read(fd, &len, sizeof len);
  // ruleid: berite.c.alloca-input
  char *body = alloca(len);
  read(fd, body, len);
}

static void handle_checked(int fd) {
  unsigned int len;
  read(fd, &len, sizeof len);
  if (len > 4096)
    return;
  // ok: berite.c.alloca-input
  char *body = alloca(len);
  read(fd, body, len);
}

int main(int argc, char **argv) {
  // ruleid: berite.c.alloca-input
  char *copy = alloca(strlen(argv[1]) + 1);
  strcpy(copy, argv[1]);
  // ruleid: berite.c.alloca-input
  void *tmp = alloca(atoi(getenv("CONTENT_LENGTH")));
  // ok: berite.c.alloca-input
  char *fixed = alloca(256);
  handle(0);
  handle_checked(0);
  return tmp != fixed;
}
