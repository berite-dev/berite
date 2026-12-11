//go:build ignore

package main

import (
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/microcosm-cc/bluemonday"
)

var page = template.Must(template.ParseFiles("page.html"))

func show(w http.ResponseWriter, r *http.Request) {
	// ruleid: berite.go.html-cast-input
	page.Execute(w, template.HTML(r.FormValue("bio")))
	// ok: berite.go.html-cast-input
	page.Execute(w, r.FormValue("bio"))
	// ok: berite.go.html-cast-input
	page.Execute(w, template.HTML(bluemonday.UGCPolicy().Sanitize(r.FormValue("bio"))))
	// ok: berite.go.html-cast-input
	page.Execute(w, template.HTML("<b>fixed</b>"))
}

func gshow(c *gin.Context) {
	// ruleid: berite.go.html-cast-input
	c.HTML(http.StatusOK, "page.html", gin.H{"bio": template.HTML(c.Query("bio"))})
}
