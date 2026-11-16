package main

import (
	"fmt"

	"gopkg.in/yaml.v2"
)

func main() {
	var v any
	fmt.Println(yaml.Unmarshal([]byte("a: 1"), &v), v)
}
