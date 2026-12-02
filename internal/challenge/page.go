package challenge

import (
	_ "embed"
	"html/template"
	"io"
)

//go:embed page.html
var pageHTML string

//go:embed page.js
var pageJS string

var pageTmpl = template.Must(template.New("c").Parse(pageHTML))

// PageData holds the values for the challenge page template.
type PageData struct {
	Token      string
	Difficulty int
	SiteName   string
	Probe      template.JS // per-token script (Issuer.ProbeJS)
	Honeypot   string      // hidden trap link for crawlers that harvest links
	Script     template.JS // set by Render
}

// Render writes the challenge page.
func Render(w io.Writer, d PageData) error {
	d.Script = template.JS(pageJS)
	return pageTmpl.Execute(w, d)
}
