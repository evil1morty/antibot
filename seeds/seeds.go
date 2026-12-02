// Package seeds embeds our own recorded data in the binary, so feeds that
// use it (embed://name) work regardless of the working directory.
package seeds

import "embed"

//go:embed *.jsonl
var FS embed.FS
