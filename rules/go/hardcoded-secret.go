//go:build ignore

package main

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

// ruleid: berite.go.hardcoded-secret
const jwtSecret = "q8w7-e6r5-t4y3-u2i1"

// ok: berite.go.hardcoded-secret
const passwordEnv = "APP_DB_PASSWORD"

type Config struct{ DBPassword string }

func sign(claims jwt.MapClaims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// ruleid: berite.go.hardcoded-secret
	return t.SignedString([]byte("k9j8h7g6f5d4s3a2"))
}

func sign2(claims jwt.MapClaims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// ok: berite.go.hardcoded-secret
	return t.SignedString([]byte(os.Getenv("JWT_KEY")))
}

func config() Config {
	return Config{
		// ruleid: berite.go.hardcoded-secret
		DBPassword: "Wint3r-is-c0ming",
	}
}

func config2() Config {
	return Config{
		// ok: berite.go.hardcoded-secret
		DBPassword: os.Getenv("DB_PASSWORD"),
	}
}
