# Contributing to kfuse

Thanks for helping make AI coding agents safer. Bug reports, docs, tests, new
secret patterns, provider routes, and CLI improvements are all welcome.

## Development setup

Go 1.22 or newer is required. There are no third-party Go dependencies.

```sh
git clone https://github.com/sambaram/kfuse.git
cd kfuse
make build
```

Run the full checks before opening a pull request:

```sh
go test -race ./...
go vet ./...
```

`make test`, `make test-race`, and `make vet` are equivalent shortcuts. See
[CLAUDE.md](CLAUDE.md) for architecture and invariants, [docs/architecture.md](docs/architecture.md)
for the Open Core boundary, and [.clinerules](.clinerules) for the hard rules
that keep this repository local-only. The enterprise control plane is a separate
private repository and is not vendored or linked here.

## Core pull request rules

1. **Zero third-party Go dependencies.** `go.mod` stays standard-library only.
2. **Never log or persist prompts, request bodies, or secret values.** Findings
   and alerts may contain only sanitized types, counts, and budget numbers.
3. **Add unit tests** for every new secret pattern, routing rule, or CLI flag,
   and a regression test for every bug fix. Use `httptest` for proxy tests and
   never call real provider APIs in tests.

## Pull requests

- Keep changes focused and describe the user-visible behavior.
- Update README.md or CLAUDE.md when routes, config, audit fields, or
  invariants change.
- Complete the checklist in the pull request template.
- Never include real credentials, prompts, request bodies, or customer data in
  issues or pull requests.

By contributing, you agree that your contributions are licensed under the
repository's [MIT license](LICENSE).
