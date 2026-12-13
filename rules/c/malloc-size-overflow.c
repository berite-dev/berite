#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

struct item {
  uint32_t id;
  char name[60];
};

static struct item *load(int fd) {
  uint32_t count;
  read(fd, &count, sizeof count);
  // ruleid: berite.c.malloc-size-overflow
  struct item *items = malloc(count * sizeof(struct item));
  read(fd, items, count * sizeof(struct item));
  return items;
}

static struct item *load_checked(int fd) {
  uint32_t count;
  read(fd, &count, sizeof count);
  if (count > SIZE_MAX / sizeof(struct item))
    return NULL;
  // ok: berite.c.malloc-size-overflow
  return malloc(count * sizeof(struct item));
}

static struct item *load_calloc(int fd) {
  uint32_t count;
  read(fd, &count, sizeof count);
  // ok: berite.c.malloc-size-overflow
  return calloc(count, sizeof(struct item));
}

static char **split(int fd) {
  char buf[4096];
  ssize_t got = read(fd, buf, sizeof buf);
  // ok: berite.c.malloc-size-overflow
  return malloc(got * sizeof(char *));
}

int main(int argc, char **argv) {
  int n = atoi(argv[1]);
  // ruleid: berite.c.malloc-size-overflow
  int *v = malloc(sizeof(int) * n);
  // ruleid: berite.c.malloc-size-overflow
  v = realloc(v, n * 2 * sizeof(int));
  // ok: berite.c.malloc-size-overflow
  int *w = malloc(16 * sizeof(int));
  load(0);
  load_checked(0);
  load_calloc(0);
  free(w);
  return 0;
}
