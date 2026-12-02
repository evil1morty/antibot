package challenge

import (
	_ "embed"
	"html/template"
	"io"
)

//go:embed page.html
var pageHTML string

var pageTmpl = template.Must(template.New("c").Parse(pageHTML))

// PageData fills the challenge page.
type PageData struct {
	Token      string
	Difficulty int
	SiteName   string
	Probe      template.JS // per-token script (Issuer.ProbeJS)
	Honeypot   string      // hidden trap link for crawlers that harvest links
}

// Render writes the challenge page.
func Render(w io.Writer, d PageData) error { return pageTmpl.Execute(w, d) }
