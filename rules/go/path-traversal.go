//go:build ignore

package main

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

const base = "/srv/files"

func download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	// ruleid: berite.go.path-traversal
	data, _ := os.ReadFile(filepath.Join(base, name))
	// ruleid: berite.go.path-traversal
	http.ServeFile(w, r, base+"/"+r.PathValue("path"))
	// ok: berite.go.path-traversal
	data2, _ := os.ReadFile(filepath.Join(base, filepath.Base(name)))
	// ok: berite.go.path-traversal
	data3, _ := os.ReadFile(filepath.Join(base, "index.html"))
	if filepath.IsLocal(name) {
		// ok: berite.go.path-traversal
		f, _ := os.Open(filepath.Join(base, name))
		defer f.Close()
	}
	w.Write(append(append(data, data2...), data3...))
}

func upload(c *gin.Context) {
	file, _ := c.FormFile("doc")
	// ruleid: berite.go.path-traversal
	c.SaveUploadedFile(file, filepath.Join(base, c.PostForm("folder"), file.Filename))
	// ruleid: berite.go.path-traversal
	c.File(filepath.Join(base, c.Param("name")))
}

func remove(c echo.Context) error {
	// ruleid: berite.go.path-traversal
	return os.RemoveAll(filepath.Join(base, c.QueryParam("dir")))
}

func offline(name string) {
	// ok: berite.go.path-traversal
	os.ReadFile(name)
}
