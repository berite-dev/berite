//go:build ignore

package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: berite.go.reflected-xss
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
	// ruleid: berite.go.reflected-xss
	w.Write([]byte("<p>" + r.FormValue("msg") + "</p>"))
	// ruleid: berite.go.reflected-xss
	io.WriteString(w, r.Header.Get("X-Note"))
	// ok: berite.go.reflected-xss
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))
	b, _ := json.Marshal(map[string]string{"name": name})
	// ok: berite.go.reflected-xss
	w.Write(b)
}

func plain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	// ok: berite.go.reflected-xss
	fmt.Fprint(w, r.FormValue("msg"))
}

func page(c echo.Context) error {
	// ruleid: berite.go.reflected-xss
	return c.HTML(http.StatusOK, "<b>"+c.QueryParam("q")+"</b>")
}

func gpage(c *gin.Context) {
	// ruleid: berite.go.reflected-xss
	c.Data(http.StatusOK, "text/html", []byte(c.Query("q")))
	// ok: berite.go.reflected-xss
	c.String(http.StatusOK, c.Query("q"))
}
