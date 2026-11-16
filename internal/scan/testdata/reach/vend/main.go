package main

import (
	"fmt"
	"os"

	"golang.org/x/text/language"
)

func main() {
	t, _ := language.Parse(os.Args[1])
	fmt.Println(t)
}
