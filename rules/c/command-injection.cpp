#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

static void lookup(int fd) {
  char host[128];
  read(fd, host, sizeof host - 1);
  std::string cmd = std::string("nslookup ") + host;
  // ruleid: berite.c.command-injection
  FILE *p = popen(cmd.c_str(), "r");
  pclose(p);
}

int main(int argc, char **argv) {
  char cmd[512];
  snprintf(cmd, sizeof cmd, "tar czf /tmp/out.tgz %s", argv[1]);
  // ruleid: berite.c.command-injection
  system(cmd);
  const char *q = getenv("QUERY_STRING");
  // ruleid: berite.c.command-injection
  execl("/bin/sh", "sh", "-c", q, (char *)0);
  // ruleid: berite.c.command-injection
  std::system(getenv("EDITOR"));

  char line[64];
  fgets(line, sizeof line, stdin);
  char run[96];
  snprintf(run, sizeof run, "kill -9 %d", atoi(line));
  // ok: berite.c.command-injection
  system(run);
  // ok: berite.c.command-injection
  system("ls -l /var/log");
  // ok: berite.c.command-injection
  execl("/bin/ls", "ls", argv[1], (char *)0);
  lookup(0);
  return 0;
}
