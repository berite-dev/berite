#include <cstdio>
#include <cstdlib>
#include <string>

void backup(const char *dir) {
  char cmd[256];
  snprintf(cmd, sizeof cmd, "tar czf /backup/out.tgz %s", dir);
  // ruleid: berite.c.shell-command-built
  system(cmd);
}

void ping(const std::string &host) {
  std::string cmd = "ping -c 1 " + host;
  // ruleid: berite.c.shell-command-built
  FILE *p = popen(cmd.c_str(), "r");
  pclose(p);
  // ruleid: berite.c.shell-command-built
  std::system(("nslookup " + host).c_str());
}

void fixed(int pid) {
  char cmd[64];
  snprintf(cmd, sizeof cmd, "kill -HUP %d", pid);
  // ok: berite.c.shell-command-built
  system(cmd);
  snprintf(cmd, sizeof cmd, "service %s reload", "nginx");
  // ok: berite.c.shell-command-built
  system(cmd);
  std::string c2 = std::string("ls ") + "-l";
  // ok: berite.c.shell-command-built
  system(c2.c_str());
  // ok: berite.c.shell-command-built
  system("sync");
}

// request data is command-injection's finding; a value from elsewhere in the same function is still this rule's
void lookup(int fd, const std::string &dir) {
  char host[128];
  read(fd, host, sizeof host - 1);
  std::string cmd = std::string("nslookup ") + host;
  // ok: berite.c.shell-command-built
  FILE *p = popen(cmd.c_str(), "r");
  pclose(p);
  std::string tar = "tar czf /tmp/out.tgz " + dir;
  // ruleid: berite.c.shell-command-built
  std::system(tar.c_str());
}
