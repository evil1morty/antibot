package challenge

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
)

//go:embed page.html
var pageHTML string

//go:embed page.js
var pageJS string

var pageTmpl = template.Must(template.New("c").Parse(pageHTML))

type PageData struct {
	Token      string
	Difficulty int
	SiteName   string
	Probe      template.JS
	Honeypot   string
	Script     template.JS
}

func Render(w io.Writer, d PageData) error {
	d.Script = template.JS(pageJS)
	return pageTmpl.Execute(w, d)
}

//go:embed blocked.html
var blockedHTML string

var blockedTmpl = template.Must(template.New("b").Parse(blockedHTML))

type BlockedData struct {
	Title, SiteName, Ref string
	RateLimited          bool
	Contact              string
	ContactHref          template.URL
}

func RenderBlocked(w io.Writer, d BlockedData) error {
	switch c := strings.TrimSpace(d.Contact); {
	case strings.HasPrefix(c, "https://") || strings.HasPrefix(c, "http://"):
		d.ContactHref = template.URL(c)
	case strings.Contains(c, "@") && !strings.ContainsAny(c, " <>\"'"):
		d.ContactHref = template.URL("mailto:" + c)
	}
	return blockedTmpl.Execute(w, d)
}
