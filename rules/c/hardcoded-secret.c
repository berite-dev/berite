#include <string.h>

#define PASSWORD_PROMPT "Password: "
// ruleid: berite.c.hardcoded-secret
#define ADMIN_PASSWORD "not-a-real-admin-password"

struct db_config {
  const char *user;
  const char *password;
};

// ruleid: berite.c.hardcoded-secret
static const char *api_key = "not-a-real-api-key";
// ruleid: berite.c.hardcoded-secret
static const char client_secret[] = "not-a-real-client-secret";

int login(const char *user, const char *pw) {
  // ruleid: berite.c.hardcoded-secret
  struct db_config cfg = {.user = "app", .password = "not-a-real-db-password"};
  // ok: berite.c.hardcoded-secret
  const char *password = getenv_password();
  // ok: berite.c.hardcoded-secret
  const char *db_password = "";
  // ok: berite.c.hardcoded-secret
  const char *secret = "changeme";
  // ok: berite.c.hardcoded-secret
  const char *password_label = "not-a-real-label";
  // ok: berite.c.hardcoded-secret
  const char *api_key_env = "APP_API_KEY";
  return strcmp(pw, cfg.password) == 0 && password && db_password && secret && password_label && api_key_env;
}
