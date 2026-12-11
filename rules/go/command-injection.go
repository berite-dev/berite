//go:build ignore

package main

import (
	"net/http"
	"os/exec"

	"github.com/go-chi/chi/v5"
	"github.com/labstack/echo/v4"
)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// ruleid: berite.go.command-injection
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	// ok: berite.go.command-injection
	out2, _ := exec.Command("ping", "-c", "1", "--", host).Output()
	// ruleid: berite.go.command-injection
	exec.Command(chi.URLParam(r, "tool"), "--version").Run()
	// ok: berite.go.command-injection
	exec.Command("sh", "-c", "uptime").Run()
	w.Write(append(out, out2...))
}

func run(c echo.Context) error {
	// ruleid: berite.go.command-injection
	return exec.CommandContext(c.Request().Context(), "bash", "-c", c.FormValue("script")).Run()
}

func offline(cmd string) {
	// ok: berite.go.command-injection
	exec.Command("sh", "-c", cmd).Run()
}
