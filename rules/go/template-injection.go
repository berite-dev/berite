//go:build ignore

package main

import (
	"html/template"
	"net/http"
	"net/url"
)

func greet(w http.ResponseWriter, r *http.Request) {
	// ruleid: berite.go.template-injection
	t, _ := template.New("greet").Parse("<h1>Hello " + r.FormValue("name") + "</h1>")
	t.Execute(w, nil)
	// ok: berite.go.template-injection
	t2 := template.Must(template.New("greet").Parse("<h1>Hello {{.}}</h1>"))
	t2.Execute(w, r.FormValue("name"))
	// ok: berite.go.template-injection
	u, _ := url.Parse(r.FormValue("next"))
	_ = u
}
