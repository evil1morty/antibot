package gpu

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestVendor(t *testing.T) {
	for r, want := range map[string]string{
		"ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)":              "nvidia",
		"ANGLE (Intel, Intel(R) HD Graphics 520 (0x00001916) Direct3D11 vs_5_0 ps_5_0, D3D11)": "intel",
		"ANGLE (AMD, AMD Radeon RX 6800 XT Direct3D11 vs_5_0 ps_5_0, D3D11)":                   "amd",
		"ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)":                   "apple",
		"Apple GPU":            "apple",
		"Adreno (TM) 740":      "qualcomm",
		"Mali-G78":             "arm",
		"PowerVR Rogue GE8320": "imagination",
		"ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)": "software",
		"ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11 vs_5_0 ps_5_0, D3D11)":             "software",
		"Mozilla": "",
		"":        "",
	} {
		if got := Vendor(r); got != want {
			t.Errorf("%q: %q want %q", r, got, want)
		}
	}
}

func TestLearning(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE gpu_hashes (hash TEXT, vendor TEXT, os TEXT, sources INTEGER DEFAULT 0, passes INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT, PRIMARY KEY (hash, vendor, os))`,
		`CREATE TABLE gpu_sources (hash TEXT, vendor TEXT, os TEXT, prefix TEXT, seen TEXT, PRIMARY KEY (hash, vendor, os, prefix))`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	s := NewStore(db)
	// One network passing many times establishes nothing.
	for i := 0; i < 10; i++ {
		s.Record(ctx, "937e3ec7", "intel", "Windows", "203.0.113.0/24")
	}
	s.Reload(ctx, 3)
	if vm, _ := s.Index().Verdict("937e3ec7", "nvidia", "Windows"); vm {
		t.Fatal("a single network must not establish a hash")
	}
	s.Record(ctx, "937e3ec7", "intel", "Windows", "198.51.100.0/24")
	s.Record(ctx, "937e3ec7", "intel", "Windows", "192.0.2.0/24")
	s.Reload(ctx, 3)
	ix := s.Index()
	if vm, om := ix.Verdict("937e3ec7", "intel", "Windows"); vm || om {
		t.Fatal("matching claim flagged")
	}
	if vm, om := ix.Verdict("937e3ec7", "nvidia", "Linux"); !vm || !om {
		t.Fatalf("contradicting claim not flagged: vendor=%v os=%v", vm, om)
	}
	if vm, _ := ix.Verdict("unknown", "nvidia", "Linux"); vm {
		t.Fatal("unknown hash judged")
	}
	if top, err := s.Top(ctx, 5); err != nil || len(top) != 1 || top[0].Sources != 3 || top[0].Passes != 12 {
		t.Fatalf("top: %+v %v", top, err)
	}
}
