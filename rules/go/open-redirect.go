//go:build ignore

package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

func login(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	// ruleid: berite.go.open-redirect
	http.Redirect(w, r, next, http.StatusFound)
	// ok: berite.go.open-redirect
	http.Redirect(w, r, "/home", http.StatusFound)
}

func back(c *gin.Context) {
	// ruleid: berite.go.open-redirect
	c.Redirect(http.StatusFound, c.Query("return_to"))
}

func out(c echo.Context) error {
	// ruleid: berite.go.open-redirect
	c.Response().Header().Set("Location", c.QueryParam("to"))
	// ok: berite.go.open-redirect
	return c.Redirect(http.StatusFound, "/")
}
