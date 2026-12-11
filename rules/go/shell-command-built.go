//go:build ignore

package main

import (
	"fmt"
	"os/exec"
)

func backup(path, host string) {
	// ruleid: berite.go.shell-command-built
	exec.Command("sh", "-c", "tar -czf /tmp/b.tgz "+path).Run()
	// ruleid: berite.go.shell-command-built
	exec.Command("/bin/bash", "-c", fmt.Sprintf("scp /tmp/b.tgz %s:", host)).Run()
	// ok: berite.go.shell-command-built
	exec.Command("sh", "-c", "sync && df -h").Run()
	// ok: berite.go.shell-command-built
	exec.Command("sh", "-c", `tar -czf /tmp/b.tgz "$1"`, "sh", path).Run()
	// ok: berite.go.shell-command-built
	exec.Command("scp", "/tmp/b.tgz", host+":").Run()
}
