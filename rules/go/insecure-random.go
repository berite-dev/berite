//go:build ignore

package main

import (
	"math/rand"
	"time"
)

const letters = "abcdefghijklmnopqrstuvwxyz0123456789"

func newSessionToken(n int) string {
	b := make([]byte, n)
	for i := range b {
		// ruleid: berite.go.insecure-random
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func reset(u *User) {
	// ruleid: berite.go.insecure-random
	u.ResetCode = rand.Intn(1000000)
	// ok: berite.go.insecure-random
	jitter := time.Duration(rand.Intn(500)) * time.Millisecond
	time.Sleep(jitter)
}

type User struct{ ResetCode int }
