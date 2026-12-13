#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

struct hdr {
  int width;
  int height;
  unsigned char kind;
};

static const char *names[4] = {"a", "b", "c", "d"};
int global_counts[256];

void load(FILE *fp) {
  struct hdr h;
  char row[16];
  const char *local_names[4] = {"a", "b", "c", "d"};
  int counts[256] = {0};
  fread(&h, sizeof h, 1, fp);
  int col = h.width / h.height;
  // ruleid: berite.c.array-index-input
  row[col] = 'x';
  // ruleid: berite.c.array-index-input
  puts(local_names[h.kind]);
  // ok: berite.c.array-index-input
  global_counts[h.kind]++;
  // ok: berite.c.array-index-input
  counts[(unsigned char)h.kind]++;
  // ok: berite.c.array-index-input
  puts(names[h.kind % 4]);
  if (h.width < 0 || h.width >= 16)
    return;
  // ok: berite.c.array-index-input
  row[h.width] = 'y';
}

static int classify(int fd) {
  char b[64];
  int table[16];
  ssize_t n = recv(fd, b, sizeof b, 0);
  // ok: berite.c.array-index-input
  if (!n || b[n - 1] != '\n')
    return -1;
  int idx = b[0];
  // ruleid: berite.c.array-index-input
  return table[idx];
}

static long stat_field(FILE *fp) {
  char b[1024];
  size_t n = fread(b, 1, sizeof b - 1, fp);
  // ok: berite.c.array-index-input
  b[n] = 0;
  return strtol(b, NULL, 10);
}

int main(int argc, char **argv) {
  int slot = atoi(argv[1]);
  int table[8];
  // ruleid: berite.c.array-index-input
  table[slot] = 1;
  // ok: berite.c.array-index-input
  puts(argv[1]);
  load(stdin);
  return table[0];
}
