# Benchmarks

These numbers come from one Windows host with a 13th Gen Intel Core i5-13420H, 12 logical CPUs, Go 1.27.4, and `windows/amd64`. The host was not isolated. Each table value is the median of five runs, with the full range in parentheses. Every benchmark completed without an error or failed assertion.

## Guard overhead and coverage

| Benchmark | Median | Range | Allocation |
| --- | --- | --- | --- |
| Assembler, 64 text-delta lines and 7.7 KiB | 28,867 ns/op, 266.04 MB/s | 28,234 to 30,482 ns/op | 8,201 B/op, 1 alloc/op |
| Assembler, one allowed tool call | 12,939 ns/op | 11,528 to 14,589 ns/op | 2,422 B/op, 17 allocs/op |
| Loop observation, canonical payload | 12,345 ns/op | 12,173 to 12,721 ns/op | 1,568 B/op, 27 allocs/op |
| Loop observation, failing tool call | 52,536 ns/op | 46,594 to 52,912 ns/op | 6,072 B/op, 119 allocs/op |
| Loop block rate, four payloads and 12 observations | 156,085 ns/op, 100% blocked | 111,120 to 158,032 ns/op | 172,409 B/op, 221 allocs/op |

`BenchmarkAssemblerTextDeltaStream` allocates once for the returned SSE bytes. The line, tool-hold, partial JSON, and event scratch arrays come from a per-response pool, are cleared before return, and are reused after `Finish`. The 300 KiB padded tool-call regression covers both Anthropic and OpenAI SSE and parses every emitted `data:` event as JSON.

## Redactor

| Benchmark | Median | Range | Allocation |
| --- | --- | --- | --- |
| Clean 4 MiB stream | 7.72 ms/op, 543.15 MB/s | 6.68 to 14.96 ms/op, 280.43 to 627.82 MB/s | 1,197 B/op, 2 allocs/op |
| 4 MiB stream with one known secret per line | 22.96 ms/op, 182.65 MB/s | 20.52 to 23.25 ms/op, 180.39 to 204.37 MB/s | 67,433 B/op, 802 allocs/op |
| Redact one short payload with one hit | 415.2 ns/op | 349.9 to 425.9 ns/op | 80 B/op, 1 alloc/op |
| Secret block rate, one known secret per case | 2,504 ns/op, 100% redacted | 2,412 to 2,558 ns/op | 576 B/op, 8 allocs/op |

Before the pooled reader, one clean pass allocated 4,278,908 bytes in 135 allocations. One hit pass allocated 16,586,768 bytes in 58,933 allocations. Both baseline passes came from a single pre-change run. Allocation counts are deterministic, while throughput varies with host frequency and load. The clean-stream timing spread was wider than the median, so treat that throughput as a ballpark. The final reader retains its output backing array across partial reads, reuses pending, output, chunk, match, and span storage, clears raw byte buffers before pooling, and looks up known redaction tokens without copying the secret bytes.

## Pricing

| Benchmark | Median | Range | Allocation |
| --- | --- | --- | --- |
| Preflight price for `gpt-5.4`, 1,024 input tokens | 1,705 ns/op | 1,637 to 1,751 ns/op | 259 to 260 B/op, 24 allocs/op |

The embedded `pricing.json` catalog is parsed and flattened once per process by `pricing.EmbeddedIndex`. The session attaches that index to the tracker, which checks it before the cached rate maps for exact provider lookup. Its map key is the normalized provider and model ID, so exact lookup is O(1). A local cache or background refresh replaces the index with the updated rate maps. This microbenchmark measures tracker admission and reservation work on the built-in rate path, not only the map lookup.

## Process footprint and build size

| Measurement | Result |
| --- | --- |
| Idle `kfuse serve --port 18787 --offline`, one sample after the listening banner | 12,300,288 bytes working set, 50,036,736 bytes private |
| Stripped `bin/kfuse.exe`, Go 1.27.4 | 9,329,152 bytes |
| ZIP archive containing the stripped executable | 3,857,576 bytes |

The release flags are `-trimpath -buildvcs=false` and `-ldflags="-s -w -buildid="`. The stripped uncompressed executable is about 9 MB (9,329,152 bytes), and the compressed release ZIP is about 3.8 MB (3,857,576 bytes).

## Reproduce

```powershell
go test -bench . -benchmem -count=5 ./internal/guard
go test -bench . -benchmem -count=5 ./pkg/redactor
go test -bench . -benchmem -count=5 ./internal/budget
go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o bin/kfuse.exe ./cmd/kfuse
```

On shells that accept `-bench=.`, that spelling is equivalent to `-bench .`.
