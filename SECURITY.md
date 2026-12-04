# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `main` branch | Yes |
| Latest `v0.x` release | Yes |
| Older releases | No |

Please reproduce the issue on `main` or the latest release before reporting it.

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Use GitHub Private
Vulnerability Reporting:

1. Open this repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Include the affected version or commit, impact, a minimal reproduction, and
   any relevant configuration with secrets removed.

This private channel covers, among other things:

- secret-scanner bypasses or false negatives;
- loopback exposure or routes that forward outside the configured upstream;
- session, daily-budget, or loop-breaker enforcement bypasses;
- leaks of prompts, request bodies, or secret values into logs, state, audit,
  webhooks, or control-plane uploads;
- installer, checksum, or release-chain concerns.

Never include real API keys, tokens, prompts, request bodies, or customer data.
Use synthetic credentials in reproductions.

We will acknowledge the report, investigate, and coordinate a fix and
disclosure timeline with you. Please allow a reasonable window before public
disclosure. There is no bug bounty.
