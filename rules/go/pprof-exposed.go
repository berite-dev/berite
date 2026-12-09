//go:build ignore

package main

import (
	"net/http"
	// ruleid: berite.go.pprof-exposed
	_ "net/http/pprof"
	// ok: berite.go.pprof-exposed
	_ "embed"
)

func main() {
	http.ListenAndServe(":8080", nil)
}
