package challenge

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The generated JavaScript must compute exactly what Go expects. Runs the
// probes in Node with a minimal DOM stub (skipped when node is missing).
func TestProbeJSMatchesGo(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute, Difficulty: 1})
	var js strings.Builder
	js.WriteString(`var document={createElement:function(t){return {tagName:t.toUpperCase()}},documentElement:{nodeName:"HTML"}};var out=[];` + "\n")
	var want []string
	for i := 0; i < 300; i++ {
		tok, _ := is.Issue("b", "/")
		js.WriteString("(function(){" + string(is.ProbeJS(tok)) + "out.push(String(__abp()));})();\n")
		want = append(want, is.ProbeAnswer(tok))
	}
	js.WriteString(`console.log(out.join(","));`)
	f := filepath.Join(t.TempDir(), "probe.js")
	if err := os.WriteFile(f, []byte(js.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command(node, f).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(b)), ",")
	if len(got) != len(want) {
		t.Fatalf("got %d results", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("probe %d: js %s, go %s", i, got[i], want[i])
		}
	}
}

func TestProbeDiffersPerToken(t *testing.T) {
	is, _ := NewIssuer(make([]byte, 32), Config{TokenTTL: time.Minute})
	a, _ := is.Issue("b", "/")
	b, _ := is.Issue("b", "/")
	if is.ProbeJS(a) == is.ProbeJS(b) || is.ProbeAnswer(a) == is.ProbeAnswer(b) {
		t.Fatal("probe must differ per token")
	}
	if is.ProbeAnswer("forged.token") != "" {
		t.Fatal("forged token must not yield an answer")
	}
}

// page.js must parse (node --check), since nothing else compiles it.
func TestPageJSParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	if out, err := exec.Command(node, "--check", "page.js").CombinedOutput(); err != nil {
		t.Fatalf("page.js: %v\n%s", err, out)
	}
}
