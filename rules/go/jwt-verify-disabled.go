//go:build ignore

package main

import (
	"github.com/golang-jwt/jwt/v5"
)

func claims(raw string, key []byte) (jwt.MapClaims, error) {
	c := jwt.MapClaims{}
	// ruleid: berite.go.jwt-verify-disabled
	_, _, err := jwt.NewParser().ParseUnverified(raw, c)
	// ok: berite.go.jwt-verify-disabled
	_, err = jwt.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}))
	return c, err
}

func none(t *jwt.Token) (any, error) {
	// ruleid: berite.go.jwt-verify-disabled
	return jwt.UnsafeAllowNoneSignatureType, nil
}
