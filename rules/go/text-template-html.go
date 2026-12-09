//go:build ignore

package main

import (
	"net/http"
	"os"
	"text/template"
)

var page = template.Must(template.New("p").Parse("<h1>{{.}}</h1>"))

func show(w http.ResponseWriter, r *http.Request) {
	// ruleid: berite.go.text-template-html
	page.Execute(w, r.FormValue("name"))
	// ruleid: berite.go.text-template-html
	page.ExecuteTemplate(w, "p", nil)
	// ok: berite.go.text-template-html
	page.Execute(os.Stdout, "config")
}
