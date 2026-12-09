package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/sambaram/kfuse/internal/cloud"
)

const loginUsage = `Usage:
  kfuse login --cloud-url URL --token TOKEN [--no-verify]

Connects this machine to a kfuse-cloud control plane. Credentials are stored in
~/.kfuse/cloud.json with mode 0600 and are never printed.

After login, new sessions:

  - apply organization policy as a floor (Policy Lock): a local flag or project
    config may be stricter, never weaker;
  - upload sanitized metadata events (event types, provider/model labels, USD
    amounts, secret types) to the control plane.

Prompts, request bodies, source code, file paths, and secret values are never
uploaded. Local budgets, loop breaking, and redaction keep working offline.

Need org-wide budget locks and Slack alerts? Request kfuse-cloud early access at: https://sambaram.github.io/kfuse/teams

Flags:
  --cloud-url URL  control plane base URL, for example https://kfuse.example.com
  --token TOKEN    device token issued by your organization
  --no-verify      store the credentials without contacting the control plane
`

const logoutUsage = `Usage:
  kfuse logout

Removes ~/.kfuse/cloud.json. Local enforcement and the local audit log are
unaffected; only Policy Lock and metadata event reporting stop.
`

func loginCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, loginUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cloudURL := fs.String("cloud-url", "", "control plane base URL")
	token := fs.String("token", "", "device token issued by your organization")
	noVerify := fs.Bool("no-verify", false, "store credentials without contacting the control plane")
	fs.Usage = func() { fmt.Fprint(stderr, loginUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: login takes no positional arguments")
		return 2
	}

	creds := cloud.Credentials{
		CloudURL: strings.TrimSpace(*cloudURL),
		Token:    strings.TrimSpace(*token),
	}
	if creds.CloudURL == "" || creds.Token == "" {
		fmt.Fprintln(stderr, "kfuse: --cloud-url and --token are required")
		fmt.Fprintln(stderr, "Need org-wide budget locks and Slack alerts? Request kfuse-cloud early access at: https://sambaram.github.io/kfuse/teams")
		fmt.Fprint(stderr, loginUsage)
		return 2
	}
	client, err := cloud.NewClient(creds, nil)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 2
	}
	if !*noVerify {
		ctx, cancel := context.WithTimeout(context.Background(), cloud.DefaultTimeout)
		verifyErr := client.Verify(ctx)
		cancel()
		switch {
		case errors.Is(verifyErr, cloud.ErrUnauthorized):
			fmt.Fprintln(stderr, "kfuse: the control plane rejected this device token")
			return 1
		case verifyErr != nil:
			fmt.Fprintf(stderr, "kfuse: warning: could not verify the control plane (%v); saving credentials anyway\n", verifyErr)
		}
	}

	path, err := cloud.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	if err := cloud.Save(path, creds); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Logged in to %s\n", strings.TrimRight(creds.CloudURL, "/"))
	fmt.Fprintf(stdout, "Credentials stored at %s (mode 0600)\n", path)
	fmt.Fprintln(stdout, "Policy Lock and metadata-only event reporting are active for new sessions.")
	fmt.Fprintln(stdout, "Run \"kfuse logout\" to disconnect.")
	return 0
}

func logoutCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, logoutUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse logout", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, logoutUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: logout takes no positional arguments")
		return 2
	}

	path, err := cloud.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	if _, err := cloud.Load(path); errors.Is(err, cloud.ErrNotConfigured) {
		fmt.Fprintln(stdout, "Not logged in; nothing to remove")
		return 0
	}
	if err := cloud.Clear(path); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Logged out; removed %s\n", path)
	fmt.Fprintln(stdout, "Local budgets, loop breaking, redaction, and the local audit log are unchanged.")
	return 0
}

// loadCloudClient resolves optional control-plane credentials for a session.
// Any failure is non-fatal: kfuse keeps enforcing locally and runs offline.
func loadCloudClient(stderr io.Writer) *cloud.Client {
	creds, err := cloud.LoadDefault()
	if errors.Is(err, cloud.ErrNotConfigured) {
		return nil
	}
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: warning: cloud integration disabled: %v\n", err)
		return nil
	}
	client, err := cloud.NewClient(creds, nil)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: warning: cloud integration disabled: %v\n", err)
		return nil
	}
	return client
}
