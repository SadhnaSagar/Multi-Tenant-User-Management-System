// Package migrations embeds the SQL migrations into the binary so the API
// can migrate the database without shipping extra files.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
