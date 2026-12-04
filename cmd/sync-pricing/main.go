// Command sync-pricing rebuilds the repository's pricing.json from OpenRouter's
// public model catalog. It is intended for the scheduled GitHub Actions job.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/sambaram/kfuse/internal/pricing"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync-pricing", flag.ContinueOnError)
	fs.SetOutput(stderr)
	source := fs.String("source", pricing.OpenRouterSource, "OpenRouter models endpoint")
	output := fs.String("output", "pricing.json", "catalog output path")
	timeout := fs.Duration("timeout", 30*time.Second, "HTTP timeout")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: sync-pricing [--source URL] [--output FILE] [--timeout DURATION]")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "sync-pricing: unexpected positional arguments")
		return 2
	}

	existing := pricing.Catalog{}
	if catalog, err := pricing.Load(*output); err == nil {
		existing = catalog
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "sync-pricing: read existing catalog: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	data, err := pricing.FetchOpenRouter(ctx, &http.Client{Timeout: *timeout}, *source)
	if err != nil {
		fmt.Fprintf(stderr, "sync-pricing: %v\n", err)
		return 1
	}
	catalog, err := pricing.BuildOpenRouterCatalog(data, existing, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "sync-pricing: build catalog: %v\n", err)
		return 1
	}
	encoded, err := pricing.Encode(catalog)
	if err != nil {
		fmt.Fprintf(stderr, "sync-pricing: encode catalog: %v\n", err)
		return 1
	}

	changed := true
	if previous, err := os.ReadFile(*output); err == nil && bytes.Equal(previous, encoded) {
		changed = false
	}
	if changed {
		if err := writeAtomic(*output, encoded); err != nil {
			fmt.Fprintf(stderr, "sync-pricing: write catalog: %v\n", err)
			return 1
		}
	}
	models := 0
	for _, providerModels := range catalog.Providers {
		models += len(providerModels)
	}
	state := "unchanged"
	if changed {
		state = "updated"
	}
	fmt.Fprintf(stdout, "%s: %d models (%s)\n", *output, models, state)
	return 0
}

// writeAtomic publishes the generated repository file without leaving a
// partial JSON document if the process is interrupted.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".pricing-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
