package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sambaram/kfuse/enterprise/internal/server"
)

const (
	defaultAddr    = "127.0.0.1:9090"
	defaultPolicy  = "./org-policy.yaml"
	defaultDataDir = "./kfuse-server-data"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "report" {
		if err := runReport(args[1:], stdout, stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(stderr, "kfuse-server report: %v\n", err)
			return 1
		}
		return 0
	}
	if err := runServer(args, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "kfuse-server: %v\n", err)
		return 1
	}
	return 0
}

func runServer(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("kfuse-server", flag.ContinueOnError)
	flags.SetOutput(stderr)
	addr := flags.String("addr", defaultAddr, "HTTP listen address")
	policyPath := flags.String("policy", defaultPolicy, "organization policy YAML path")
	dataDir := flags.String("data-dir", defaultDataDir, "server data directory")
	adminKey := flags.String("admin-key", "", "admin bearer key (or KFUSE_ADMIN_KEY)")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: kfuse-server [--addr ADDR] [--policy FILE] [--data-dir DIR] [--admin-key KEY]")
		fmt.Fprintln(stderr, "       kfuse-server report [--since YYYY-MM-DD] [--format table|csv|json] [--data-dir DIR]")
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		flags.Usage()
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	key := resolveAdminKey(*adminKey)
	if key == "" {
		return fmt.Errorf("--admin-key or KFUSE_ADMIN_KEY is required")
	}

	policies, err := server.NewPolicyManager(*policyPath)
	if err != nil {
		return err
	}
	store, err := server.OpenEventStore(*dataDir)
	if err != nil {
		return err
	}
	defer store.Close()

	handler, err := server.NewHTTPHandler(server.HTTPConfig{
		Policies: policies,
		Store:    store,
		AdminKey: key,
	})
	if err != nil {
		return err
	}

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go policies.Watch(ctx, func(err error) {
		fmt.Fprintf(stderr, "kfuse-server: policy reload rejected: %v\n", err)
	})

	fmt.Fprintf(stderr, "kfuse-server %s listening on %s\n", version, *addr)
	fmt.Fprintf(stderr, "policy: %s\nevents: %s\n", *policyPath, store.Path())
	serverErrors := make(chan error, 1)
	go func() {
		err := httpServer.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErrors <- err
			return
		}
		serverErrors <- nil
	}()

	select {
	case err := <-serverErrors:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shut down HTTP server: %w", err)
		}
		return <-serverErrors
	}
}

func resolveAdminKey(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("KFUSE_ADMIN_KEY")
}

func runReport(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("kfuse-server report", flag.ContinueOnError)
	flags.SetOutput(stderr)
	sinceText := flags.String("since", "", "include events on or after local date YYYY-MM-DD")
	format := flags.String("format", "table", "output format: table, csv, or json")
	dataDir := flags.String("data-dir", defaultDataDir, "server data directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected report arguments: %v", flags.Args())
	}
	var since *time.Time
	if *sinceText != "" {
		cutoff, err := time.ParseInLocation("2006-01-02", *sinceText, time.Local)
		if err != nil {
			return fmt.Errorf("--since must use YYYY-MM-DD")
		}
		since = &cutoff
	}
	events, err := server.ReadEventDir(*dataDir)
	if err != nil {
		return err
	}
	report, err := server.BuildReport(events, since)
	if err != nil {
		return err
	}
	return server.WriteReport(stdout, report, *format)
}
