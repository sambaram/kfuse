# Benchmarks

Numbers below are from one Windows host (13th Gen Intel Core i5-13420H, 12 logical CPUs, Go 1.27.4, `windows/amd64`). Redactor runs are the median of 5, with the range in parentheses. `go test` reported no benchmark failures. There is no CPU profile. The hit-path bench allocates about 59,000 times per pass, against 135 on the clean path, so the slower hit rate is allocation work inside the timed `io.Copy`.

| Path | Result |
| --- | --- |
| SSE `text_delta` forwarding | Not timed. The assembler releases a text line when the SSE line completes. It holds only an open tool block, up to 256 KiB. |
| Clean-path streaming redactor | 284 MB/s (264 to 311). `BenchmarkStreamRedactor`, 4 MiB payload, 32 harvested secrets, one core. |
| Secret-hit streaming redactor | 148 MB/s (142 to 152). `BenchmarkStreamRedactorWithHits`, one known secret on every line of the same 4 MiB shape. |
| Process start | `kfuse version`, `CGO_ENABLED=0` `-trimpath` build. Median 27 ms over 5 runs (17 to 93 ms). |
| Idle `kfuse serve --offline` | One sample, taken after the listening line and before any request. Working set 11.8 MB. Private bytes 48 MB. Wall time to the listening line was 423 ms, including process start. |

```bash
go test -bench 'BenchmarkStreamRedactor' -benchmem -count=5 -benchtime=1s ./pkg/redactor/
```
