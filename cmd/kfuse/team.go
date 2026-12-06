package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
)

// teamUsage is a static ad for the private Team Control Plane. It keeps the
// local MIT binary free of any cloud, network, or credential code.
const teamUsage = `kfuse Team Control Plane (Early Access)
• Org-wide USD budget caps & policy locks
• Real-time Slack alerts for retry loops & secret leaks
• Centralized compliance audit logs

Join the pilot waitlist: https://tally.so/r/Vp0pvv
`

func teamCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, teamUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse team", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, teamUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: team takes no positional arguments")
		return 2
	}
	fmt.Fprint(stdout, teamUsage)
	return 0
}
