//go:build ignore

package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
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

// a getter named like a query method (gin and fiber c.Query, fiber c.Get) reads request data, it doesn't run SQL
func ginGetters(c *gin.Context) {
	// ok: berite.go.sql-injection
	id := c.Query("id")
	// ok: berite.go.sql-injection
	db.QueryRow("SELECT name FROM item WHERE id = $1", c.Query("id"))
	// ruleid: berite.go.sql-injection
	db.Query("SELECT * FROM item WHERE id = " + id)
}

func echoGetters(c echo.Context) error {
	// ok: berite.go.sql-injection
	id := c.QueryParam("id")
	// ok: berite.go.sql-injection
	_, err := db.Exec("DELETE FROM item WHERE id = $1", id)
	// ruleid: berite.go.sql-injection
	db.Exec("DELETE FROM item WHERE owner = '" + c.QueryParam("owner") + "'")
	return err
}

func fiberGetters(ctx *fiber.Ctx) error {
	// ok: berite.go.sql-injection
	id := ctx.Query("id", "0")
	// ok: berite.go.sql-injection
	token := ctx.Get("Authorization", "")
	var name string
	// ok: berite.go.sql-injection
	xdb.Get(&name, "SELECT name FROM item WHERE id = $1 AND token = $2", ctx.Query("id"), token)
	// ruleid: berite.go.sql-injection
	xdb.Get(&name, "SELECT name FROM item WHERE id = "+id)
	return ctx.SendString(name)
}

func offline(name string) {
	// ok: berite.go.sql-injection
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}
