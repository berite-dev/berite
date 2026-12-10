#include <libpq-fe.h>
#include <mysql.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>

static void find_user(sqlite3 *db) {
  const char *name = getenv("REMOTE_USER");
  char sql[256];
  snprintf(sql, sizeof sql, "SELECT id FROM users WHERE name = '%s'", name);
  // ruleid: berite.c.sql-injection
  sqlite3_exec(db, sql, NULL, NULL, NULL);
}

static void find_user_safe(sqlite3 *db) {
  const char *name = getenv("REMOTE_USER");
  sqlite3_stmt *st;
  // ok: berite.c.sql-injection
  sqlite3_prepare_v2(db, "SELECT id FROM users WHERE name = ?", -1, &st, NULL);
  sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
  char *q = sqlite3_mprintf("SELECT id FROM users WHERE name = %Q", name);
  // ok: berite.c.sql-injection
  sqlite3_exec(db, q, NULL, NULL, NULL);
}

int main(int argc, char **argv) {
  sqlite3 *db;
  sqlite3_open("app.db", &db);
  find_user(db);
  find_user_safe(db);

  MYSQL *my = mysql_init(NULL);
  char q[512], q2[512];
  sprintf(q, "DELETE FROM posts WHERE id = %s", getenv("QUERY_STRING"));
  // ruleid: berite.c.sql-injection
  mysql_query(my, q);
  sprintf(q2, "DELETE FROM posts WHERE id = %d", atoi(getenv("QUERY_STRING")));
  // ok: berite.c.sql-injection
  mysql_query(my, q2);

  PGconn *pg = PQconnectdb("");
  char line[200];
  fgets(line, sizeof line, stdin);
  // ruleid: berite.c.sql-injection
  PQexec(pg, line);
  const char *vals[1] = {line};
  // ok: berite.c.sql-injection
  PQexecParams(pg, "SELECT 1 FROM t WHERE a = $1", 1, NULL, vals, NULL, NULL, 0);
  return 0;
}
