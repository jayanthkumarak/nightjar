// Package policy embeds the policy files Nightjar ships, so a running binary
// can tell its own defaults from same-named files in another repository.
package policy

import "embed"

// Files holds the bundled Gleaner tasks, keyed by path relative to policy/.
//
//go:embed gleaner/audit/.gleaner/audit/task.json
//go:embed gleaner/tune/.gleaner/tune/task.json
//go:embed gleaner/tune-canary/.gleaner/tune/task.json
var Files embed.FS
