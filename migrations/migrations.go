// Package migrations embeds the SQL schema; internal/db applies the *.up.sql files in name order.
package migrations

import "embed"

//go:embed *.up.sql
var FS embed.FS
