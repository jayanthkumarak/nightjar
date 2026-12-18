// Package numbat embeds the vendored Numbat JSON Schemas so
// internal/schema can compile validators without relative-path tricks.
package numbat

import "embed"

// FS holds api/events/numbat/v0.4.0 and v0.5.0 schema files.
//
//go:embed v0.4.0/*.json v0.5.0/*.json
var FS embed.FS
