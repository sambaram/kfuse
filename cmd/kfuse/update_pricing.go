package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/sambaram/kfuse/internal/pricing"
)

const updatePricingUsage = `Usage:
  kfuse update-pricing

Downloads the complete provider pricing catalog from the kfuse repository and
atomically replaces ~/.kfuse/pricing.json. The background daily refresh is
controlled by auto_update_pricing and offline in config.yaml; this command
always performs a refresh.

Exit status is 0 when the cache is current or was updated, and 1 on failure.
`

func updatePricingCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, updatePricingUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse update-pricing", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, updatePricingUsage)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: update-pricing takes no positional arguments")
		return 2
	}
	path, err := pricing.DefaultCachePath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return runPricingUpdate(context.Background(), path, pricing.DefaultRemoteURL,
		&http.Client{Timeout: 10 * time.Second}, stdout, stderr)
}

func runPricingUpdate(ctx context.Context, path, source string, client *http.Client, stdout, stderr io.Writer) int {
	result, err := pricing.Refresh(ctx, pricing.Options{
		Path:   path,
		URL:    source,
		Client: client,
	})
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: update-pricing: %v\n", err)
		return 1
	}
	if result.NotModified {
		fmt.Fprintf(stdout, "Pricing cache is up to date: %s\n", path)
		return 0
	}
	fmt.Fprintf(stdout, "Updated pricing cache: %s (%d models)\n", path, result.Models)
	return 0
}
