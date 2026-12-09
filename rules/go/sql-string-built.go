//go:build ignore

package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

func find(db *sql.DB, name, table string, ids []int) {
	// ruleid: berite.go.sql-string-built
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")
	// ruleid: berite.go.sql-string-built
	db.ExecContext(context.Background(), fmt.Sprintf("DELETE FROM users WHERE name = '%s'", name))
	// ruleid: berite.go.sql-string-built
	q := fmt.Sprintf("UPDATE users SET name = '%s'", name)
	db.Exec(q)
	// ok: berite.go.sql-string-built
	db.Query("SELECT * FROM users WHERE name = $1", name)
	// ok: berite.go.sql-string-built
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id IN (%s)", strings.Repeat("?,", len(ids)-1)+"?"))
	// ok: berite.go.sql-string-built
	msg := fmt.Sprintf("select %s", name)
	fmt.Println(msg)
	// ok: berite.go.sql-string-built
	db.QueryRow(`SELECT count(*) FROM entries WHERE ` + buildCondition())
	// ok: berite.go.sql-string-built
	db.QueryRow(`SELECT true FROM users WHERE ` + quoteIdentifier(name) + `=$1`, 1)
	countColumn := ""
	// ok: berite.go.sql-string-built
	db.Query(`SELECT ` + countColumn + ` id FROM entries`)
	// ok: berite.go.sql-string-built
	db.Query(fmt.Sprintf("SELECT id FROM entries ORDER BY %s", table+".id"))
}

func buildCondition() string   { return "id = $1" }
func quoteIdentifier(s string) string { return `"` + s + `"` }
