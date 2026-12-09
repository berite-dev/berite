//go:build ignore

package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func login(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    token,
		HttpOnly: true,
		// ruleid: berite.go.cookie-insecure
		Secure: false,
	})
	// ruleid: berite.go.cookie-insecure
	http.SetCookie(w, &http.Cookie{Name: "auth_token", Value: token, Secure: true})
	// ok: berite.go.cookie-insecure
	http.SetCookie(w, &http.Cookie{Name: "auth_token", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	// ok: berite.go.cookie-insecure
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
	req, _ := http.NewRequest("GET", "https://api.example.com/", nil)
	// ok: berite.go.cookie-insecure
	req.AddCookie(&http.Cookie{Name: "api-token", Value: token})
}

func glogin(c *gin.Context, token string) {
	// ruleid: berite.go.cookie-insecure
	c.SetCookie("session", token, 3600, "/", "", false, true)
	// ok: berite.go.cookie-insecure
	c.SetCookie("session", token, 3600, "/", "", true, true)
}
