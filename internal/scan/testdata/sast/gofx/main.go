// gosec fixture (D41): every issue below is on purpose; yaml.v3 is not in the sandbox (offline).
package main

import (
	"crypto/md5"
	"fmt"
	"os"
	"os/exec"

	"gopkg.in/yaml.v3"
)

func main() {
	out, _ := yaml.Marshal(map[string]int{"a": 1})
	fmt.Println(md5.Sum(out))
	exec.Command(os.Args[1]).Run() // #nosec G204
	os.WriteFile("out.txt", out, 0o644)
}
