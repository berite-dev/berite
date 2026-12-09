//go:build ignore

package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
)

func fetch(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: berite.go.ssrf
	resp, _ := http.Get(target)
	// ruleid: berite.go.ssrf
	req, _ := http.NewRequest("GET", "http://"+r.FormValue("host")+"/status", nil)
	// ok: berite.go.ssrf
	resp2, _ := http.Get("https://api.example.com/users/" + url.PathEscape(r.FormValue("id")))
	// ok: berite.go.ssrf
	resp3, _ := http.Get(fmt.Sprintf("https://api.example.com/search?q=%s", target))
	// ok: berite.go.ssrf
	resp4, _ := http.Get("https://api.example.com/health")
	io.Copy(w, resp.Body)
	_, _, _, _ = req, resp2, resp3, resp4
}

func proxy(c *gin.Context) {
	client := &http.Client{}
	// ruleid: berite.go.ssrf
	resp, _ := client.Get(c.Query("u"))
	c.DataFromReader(200, resp.ContentLength, "application/octet-stream", resp.Body, nil)
}

func offline(u string) {
	// ok: berite.go.ssrf
	http.Get(u)
}
