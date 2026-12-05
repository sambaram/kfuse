# kfuse Enterprise archive

This directory preserves the previous in-repository control-plane prototype and
is intentionally excluded from the OSS module. It is a separate Go module so
`go build ./...`, `go test ./...`, and `go vet ./...` at the repository root do
not compile or ship Enterprise code.

The private `kfuse-enterprise` repository should treat this code as migration
material. The commercial product should live independently, use the public OSS
extension hook (`internal/extensions` in the MIT repository), and own its
database, SSO/RBAC, audit retention, dashboard, and deployment lifecycle.

## Private build hook

Keep the private module path under the public prefix
(`github.com/sambaram/kfuse/enterprise`) so it may import
`github.com/sambaram/kfuse/internal/extensions`. Register a factory from an
`init` function and add a build-tagged blank import under the copied
`cmd/kfuse` build:

```go
//go:build enterprise

package main

import _ "github.com/sambaram/kfuse/enterprise/runtime"
```

Build the commercial binary with `go build -tags enterprise ./cmd/kfuse`. The
factory receives `Config.Spend` for local lease utilization and
`Config.ApplyPolicy` to apply remote policy without bypassing local caps.

The archived prototype is stdlib-only and still uses local JSONL storage. It is
not a production control plane.
