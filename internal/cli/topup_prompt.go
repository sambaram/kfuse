package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// AskTopUpUSD is the interactive session extension offered at the cap.
const AskTopUpUSD = 5.00

// IsInteractive reports whether r is a terminal. Pipes and tests are not
// interactive, so on_limit: ask falls back to a hard stop.
func IsInteractive(r io.Reader) bool {
	file, ok := r.(*os.File)
	if !ok || file == nil {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// PromptSessionTopUp asks the operator to extend the session cap by $5.
// Enter confirms. "q" stops. Any other reply stops. The prompt contains USD
// figures only.
func PromptSessionTopUp(in io.Reader, out io.Writer, spentUSD, limitUSD float64) float64 {
	if in == nil || out == nil {
		return 0
	}
	if spentUSD < 0 {
		spentUSD = 0
	}
	if limitUSD < 0 {
		limitUSD = 0
	}
	fmt.Fprintf(out, "Hit session cap ($%.2f/$%.2f). Press [Enter] to add $5.00 and continue, or 'q' to stop: ", spentUSD, limitUSD)
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return 0
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return AskTopUpUSD
	}
	if strings.EqualFold(line, "q") || strings.EqualFold(line, "quit") {
		return 0
	}
	return 0
}
