package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/evil1morty/antibot/internal/feeds"
)

func feedsCmd(cfgPath string, log *slog.Logger, args []string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	runner := &feeds.Runner{DB: st.DB, Fetch: feeds.NewFetcher(), Log: log}
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		list, err := runner.List(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tKIND\tON\tCATEGORY\tSCORE\tRECORDS\tLAST OK\tERROR")
		total := 0
		for _, f := range list {
			on := "-"
			if f.Enabled {
				on = "y"
			}
			total += f.LastCount
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%.60s\n", f.Name, f.Kind, on, f.Category, f.Score, f.LastCount, f.LastSuccess, f.LastError)
		}
		tw.Flush()
		fmt.Printf("%d feeds, %d records\n", len(list), total)
		return nil
	case "update":
		fs := flag.NewFlagSet("update", flag.ExitOnError)
		force := fs.Bool("force", false, "ignore refresh interval and ETags")
		fs.Parse(args[1:])
		start := time.Now()
		n, err := runner.Update(ctx, fs.Args(), *force)
		log.Info("feeds updated", "changed", n, "took", time.Since(start).String())
		return err
	}
	return fmt.Errorf("unknown feeds command %q", args[0])
}
