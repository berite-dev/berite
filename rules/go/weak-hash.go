//go:build ignore

package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
)

func hashes(password, key, data []byte) {
	// ruleid: berite.go.weak-hash
	a := md5.Sum(password)
	// ruleid: berite.go.weak-hash
	h := sha1.New()
	h.Write(data)
	// ok: berite.go.weak-hash
	b := sha256.Sum256(data)
	// ok: berite.go.weak-hash
	m := hmac.New(sha1.New, key)
	_, _, _ = a, b, m
}
