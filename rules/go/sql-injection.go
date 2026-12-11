//go:build ignore

package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

var db *sql.DB
var xdb *sqlx.DB
var gdb *gorm.DB

func user(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: berite.go.sql-injection
	rows, _ := db.Query("SELECT * FROM users WHERE name = '" + name + "'")
	// ruleid: berite.go.sql-injection
	db.QueryRowContext(r.Context(), fmt.Sprintf("SELECT * FROM users WHERE id = %s", r.FormValue("id")))
	// ok: berite.go.sql-injection
	db.Query("SELECT * FROM users WHERE name = $1", name)
	stmt, _ := db.Prepare("SELECT id FROM users WHERE name = ?")
	// ok: berite.go.sql-injection
	stmt.QueryRow(name)
	id, _ := strconv.Atoi(r.FormValue("id"))
	// ok: berite.go.sql-injection
	db.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %d", id))
	_ = rows
}

func list(c *gin.Context) {
	var out []string
	// ruleid: berite.go.sql-injection
	xdb.Select(&out, "SELECT name FROM item ORDER BY "+c.Query("sort"))
	var req struct{ Name string }
	c.ShouldBindJSON(&req)
	// ruleid: berite.go.sql-injection
	gdb.Where("name = '" + req.Name + "'").Find(&out)
	// ok: berite.go.sql-injection
	gdb.Where("name = ?", req.Name).Find(&out)
	// ruleid: berite.go.sql-injection
	gdb.Raw("SELECT * FROM item WHERE owner = '" + c.Param("owner") + "'").Scan(&out)
}

func del(c echo.Context) error {
	ctx := context.Background()
	// ruleid: berite.go.sql-injection
	_, err := db.ExecContext(ctx, "DELETE FROM item WHERE id = "+c.QueryParam("id"))
	return err
}

func offline(name string) {
	// ok: berite.go.sql-injection
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}
