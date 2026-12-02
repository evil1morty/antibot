package feeds

import (
	"os"
	"testing"
)

func TestTechProbing(t *testing.T) {
	body := []byte(`## Header
{"tag": "a", "pattern": "/ampps-admin/index.php", "type": "equals"}
{"tag": "b", "pattern": "/ampps/", "type": "contains"}
{"tag": "c", "pattern": "/mlb", "type": "equals"}
{"tag": "d", "pattern": "/users/new", "type": "equals"}
{"tag": "e", "pattern": "/zipkin/", "type": "equals"}
`)
	res, err := parseTechProbing(Env{}, Feed{}, body)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tr := range res.Traps {
		got[tr.Pattern] = tr.Match
	}
	if len(got) != 2 || got["/ampps-admin/index.php"] != "exact" || got["/zipkin"] != "exact" {
		t.Fatalf("traps: %v", got)
	}
	if p := os.Getenv("TECH_PROBING_FILE"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		res, _ := parseTechProbing(Env{}, Feed{}, b)
		t.Logf("real list: %d exact traps", len(res.Traps))
	}
}
