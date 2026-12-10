#include <stdlib.h>
#include <time.h>

struct session {
  unsigned long session_id;
  char csrf[33];
};

static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";

char *make_token(char *out, int n) {
  for (int i = 0; i < n; i++)
    // ruleid: berite.c.insecure-random
    out[i] = alphabet[rand() % 36];
  return out;
}

void new_session(struct session *s) {
  // ruleid: berite.c.insecure-random
  s->session_id = random();
  for (int i = 0; i < 32; i++)
    // ruleid: berite.c.insecure-random
    s->csrf[i] = alphabet[rand() % 36];
  // ruleid: berite.c.insecure-random
  long salt = lrand48();
  (void)salt;
}

void shuffle(int *deck, int n) {
  srand(time(NULL));
  for (int i = n - 1; i > 0; i--) {
    // ok: berite.c.insecure-random
    int j = rand() % (i + 1);
    int t = deck[i];
    deck[i] = deck[j];
    deck[j] = t;
  }
}

int jitter_ms(void) {
  // ok: berite.c.insecure-random
  return 100 + rand() % 50;
}
