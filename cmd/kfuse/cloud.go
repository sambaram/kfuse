package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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

const cloudUsage = `Usage:
  kfuse cloud init --team NAME --slack WEBHOOK_URL
  kfuse cloud join TOKEN [--policy-url RAW_YAML_URL]
  kfuse cloud status
  kfuse cloud leave

Thin Cloud connects a team with no database or hosted policy server:

  init    Create a self-contained team token and print the join command.
          The default relay is https://api.kfuse.dev; override it with
          KFUSE_CLOUD_URL (or --cloud-url).
  join    Save a shared team token and optional raw YAML policy URL to
          ~/.kfuse/cloud.json (mode 0600).
  status  Inspect the saved cloud configuration without printing secrets.
  leave   Remove ~/.kfuse/cloud.json.

Alerts carry metadata only: hostname, event type, rule label, and saved USD.
Prompts, request bodies, file paths, and secret values are never sent.
`

const cloudInitUsage = `Usage:
  kfuse cloud init --team NAME --slack WEBHOOK_URL [--cloud-url URL]

Calls POST /v1/init on the stateless relay, saves team_token and cloud_url to
~/.kfuse/cloud.json (mode 0600), and prints the join command for team members.

Flags:
  --team NAME        team name shown in alerts
  --slack URL        Slack incoming webhook URL for team alerts
  --cloud-url URL    relay base URL (default https://api.kfuse.dev or KFUSE_CLOUD_URL)
`

const cloudJoinUsage = `Usage:
  kfuse cloud join TOKEN [--policy-url RAW_YAML_URL]

Saves team_token and optional policy_url to ~/.kfuse/cloud.json (mode 0600).
When policy_url is set, new sessions fetch and apply the team YAML policy.
`

const cloudStatusUsage = `Usage:
  kfuse cloud status

Shows the saved cloud URL, token presence, policy URL, and cache state.
Secrets are never printed.
`

const cloudLeaveUsage = `Usage:
  kfuse cloud leave

Removes ~/.kfuse/cloud.json. Local enforcement and the local audit log are
unchanged.
`

func cloudCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, cloudUsage)
		return 2
	}
	switch args[0] {
	case "init":
		return cloudInitCommand(args[1:], stdout, stderr)
	case "join":
		return cloudJoinCommand(args[1:], stdout, stderr)
	case "status":
		return cloudStatusCommand(args[1:], stdout, stderr)
	case "leave":
		return cloudLeaveCommand(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, cloudUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "kfuse: unknown cloud subcommand %q\n\n", args[0])
		fmt.Fprint(stderr, cloudUsage)
		return 2
	}
}

func cloudInitCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, cloudInitUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse cloud init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	team := fs.String("team", "", "team name shown in alerts")
	slack := fs.String("slack", "", "Slack incoming webhook URL")
	cloudURLFlag := fs.String("cloud-url", "", "relay base URL")
	fs.Usage = func() { fmt.Fprint(stderr, cloudInitUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: cloud init takes no positional arguments")
		return 2
	}
	teamName := strings.TrimSpace(*team)
	slackWebhook := strings.TrimSpace(*slack)
	if teamName == "" || slackWebhook == "" {
		fmt.Fprintln(stderr, "kfuse: --team and --slack are required")
		fmt.Fprint(stderr, cloudInitUsage)
		return 2
	}
	if err := cloud.ValidateWebhookURL(slackWebhook); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 2
	}
	cloudURL := strings.TrimSpace(*cloudURLFlag)
	if cloudURL == "" {
		cloudURL = cloud.ResolveCloudURL()
	}
	cloudURL = strings.TrimRight(cloudURL, "/")
	if err := cloud.ValidateCloudBaseURL(cloudURL); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), cloud.DefaultTimeout)
	resp, err := cloud.InitTeam(ctx, cloudURL, teamName, slackWebhook, nil)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: cloud init failed: %v\n", err)
		return 1
	}
	path, err := cloud.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	creds := cloud.Credentials{CloudURL: cloudURL, TeamToken: resp.TeamToken}
	if existing, loadErr := cloud.Load(path); loadErr == nil && existing.PolicyURL != "" {
		creds.PolicyURL = existing.PolicyURL
	}
	if err := cloud.Save(path, creds); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Initialized kfuse cloud for team %q\n", teamName)
	fmt.Fprintln(stdout, "Share this join command with team members:")
	fmt.Fprintf(stdout, "  %s\n", resp.JoinCmd)
	fmt.Fprintf(stdout, "Cloud config saved to %s (mode 0600)\n", path)
	return 0
}

func cloudJoinCommand(args []string, stdout, stderr io.Writer) int {
	var token, policyURL string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			fmt.Fprint(stdout, cloudJoinUsage)
			return 0
		case arg == "--policy-url":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "kfuse: --policy-url requires a URL")
				return 2
			}
			i++
			policyURL = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--policy-url="):
			policyURL = strings.TrimSpace(strings.TrimPrefix(arg, "--policy-url="))
		case strings.HasPrefix(arg, "-") && arg != "-":
			fmt.Fprintf(stderr, "kfuse: cloud join: unknown flag %s\n", arg)
			fmt.Fprint(stderr, cloudJoinUsage)
			return 2
		default:
			if token != "" {
				fmt.Fprintln(stderr, "kfuse: cloud join takes exactly one token argument")
				return 2
			}
			token = strings.TrimSpace(arg)
		}
	}
	if token == "" {
		fmt.Fprintln(stderr, "kfuse: cloud join requires a team token")
		fmt.Fprint(stderr, cloudJoinUsage)
		return 2
	}
	if err := cloud.ValidatePolicyURL(policyURL); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 2
	}
	path, err := cloud.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	cloudURL := cloud.ResolveCloudURL()
	if strings.TrimSpace(os.Getenv(cloud.CloudURLEnv)) == "" {
		if existing, loadErr := cloud.Load(path); loadErr == nil && existing.CloudURL != "" {
			cloudURL = existing.CloudURL
		}
	}
	cloudURL = strings.TrimRight(cloudURL, "/")
	if err := cloud.ValidateCloudBaseURL(cloudURL); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 2
	}
	creds := cloud.Credentials{
		CloudURL:  cloudURL,
		TeamToken: token,
		PolicyURL: policyURL,
	}
	if err := cloud.Save(path, creds); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Joined kfuse cloud at %s\n", cloudURL)
	if policyURL != "" {
		fmt.Fprintf(stdout, "Team policy sync enabled: %s\n", policyURL)
	}
	fmt.Fprintf(stdout, "Cloud config saved to %s (mode 0600)\n", path)
	return 0
}

func cloudStatusCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, cloudStatusUsage)
			return 0
		}
	}
	if len(args) > 0 {
		fmt.Fprintln(stderr, "kfuse: cloud status takes no arguments")
		return 2
	}
	path, err := cloud.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	creds, err := cloud.Load(path)
	if errors.Is(err, cloud.ErrNotConfigured) {
		fmt.Fprintln(stdout, "Cloud: not configured")
		fmt.Fprintln(stdout, "Run \"kfuse cloud init --team NAME --slack URL\" or \"kfuse cloud join TOKEN\" to connect.")
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Cloud URL  : %s\n", creds.CloudURL)
	switch {
	case creds.TeamToken != "":
		fmt.Fprintln(stdout, "Team token : configured")
	case creds.Token != "":
		fmt.Fprintln(stdout, "Device token: configured")
	}
	if creds.PolicyURL == "" {
		fmt.Fprintln(stdout, "Policy URL : (not set)")
	} else {
		fmt.Fprintf(stdout, "Policy URL : %s\n", creds.PolicyURL)
		if _, cacheErr := cloud.LoadTeamPolicyCache(""); cacheErr == nil {
			fmt.Fprintln(stdout, "Policy cache: present")
		} else {
			fmt.Fprintln(stdout, "Policy cache: not cached")
		}
	}
	if creds.SavedAt != "" {
		fmt.Fprintf(stdout, "Saved at   : %s\n", creds.SavedAt)
	}
	fmt.Fprintf(stdout, "Config     : %s\n", path)
	return 0
}

func cloudLeaveCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, cloudLeaveUsage)
			return 0
		}
	}
	if len(args) > 0 {
		fmt.Fprintln(stderr, "kfuse: cloud leave takes no arguments")
		return 2
	}
	path, err := cloud.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	if _, err := cloud.Load(path); errors.Is(err, cloud.ErrNotConfigured) {
		fmt.Fprintln(stdout, "Not connected; nothing to remove")
		return 0
	}
	if err := cloud.Clear(path); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Left kfuse cloud; removed %s\n", path)
	fmt.Fprintln(stdout, "Local enforcement and the local audit log are unchanged.")
	return 0
}

// SendAlertAsync relays a metadata-only team alert in the background. It is a
// thin alias for cloud.SendAlertAsync for CLI-package callers.
func SendAlertAsync(eventType, rule string, savedUSD float64) {
	cloud.SendAlertAsync(eventType, rule, savedUSD)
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

// loadCloudClient resolves optional legacy control-plane credentials for a
// session. A team-only thin-cloud config (team_token without token) leaves the
// legacy client nil; team policy sync and alerts use cloud.json directly. Any
// failure is non-fatal: kfuse keeps enforcing locally and runs offline.
func loadCloudClient(stderr io.Writer) *cloud.Client {
	creds, err := cloud.LoadDefault()
	if errors.Is(err, cloud.ErrNotConfigured) {
		return nil
	}
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: warning: cloud integration disabled: %v\n", err)
		return nil
	}
	if strings.TrimSpace(creds.Token) == "" {
		return nil
	}
	client, err := cloud.NewClient(creds, nil)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: warning: cloud integration disabled: %v\n", err)
		return nil
	}
	return client
}
