//go:build ignore

package main

import (
	"fmt"
	"net/http"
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

// request data is command-injection's finding; a value from elsewhere in the same handler is still this rule's
func ping(w http.ResponseWriter, r *http.Request) {
	gateway := defaultGateway()
	// ok: berite.go.shell-command-built
	exec.Command("sh", "-c", "ping -c 1 "+r.FormValue("host")).Run()
	// ruleid: berite.go.shell-command-built
	exec.Command("sh", "-c", "ping -c 1 "+gateway).Run()
}
