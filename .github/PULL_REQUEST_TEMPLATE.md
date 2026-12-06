## Summary

<!-- What changed, and why? -->

## Related issue

<!-- Fixes #... -->

## Checklist

- [ ] Added unit tests for new secret patterns, routing rules, or CLI flags.
- [ ] Added a regression test for any fixed bug.
- [ ] `go test -race ./...` passes locally.
- [ ] `go vet ./...` passes locally.
- [ ] No third-party Go dependencies were added (`go.mod` remains stdlib-only).
- [ ] No control-plane, cloud, or background-telemetry code was added; local-only behavior is preserved.
- [ ] No prompts, request bodies, or secret values are logged, persisted, or returned.
- [ ] Updated README.md or CLAUDE.md if behavior, config, routes, audit fields, or invariants changed.

## Notes for reviewers

<!-- Anything reviewers should focus on? -->
