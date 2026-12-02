// Package seeds embeds recorded fingerprint data in the binary, so feeds
// using embed://name work regardless of the working directory.
package seeds

import "embed"

// FS holds the embedded seed files.
//
//go:embed *.jsonl
var FS embed.FS
