package dataset

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"testing"

	_ "modernc.org/sqlite"
)

// go test ./internal/dataset -bench . -args -db=path  (skipped without ANTIBOT_BENCH_DB)
func BenchmarkLookups(b *testing.B) {
	path := os.Getenv("ANTIBOT_BENCH_DB")
	if path == "" {
		b.Skip("set ANTIBOT_BENCH_DB to a populated antibot.db")
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		b.Fatal(err)
	}
	d, err := Load(context.Background(), db, 16)
	if err != nil {
		b.Fatal(err)
	}
	ip := netip.MustParseAddr("81.2.69.142")
	b.Run("ua-miss", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			d.Bots.Match(fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36", i))
		}
	})
	b.Run("ip+asn", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			d.IP.Lookup(ip)
			d.ASN.Lookup(ip)
		}
	})
}
