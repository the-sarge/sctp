# Changelog

Releases of the fork `github.com/the-sarge/sctp`. Tags before `v1.13.0` are upstream `pion/sctp` releases inherited with the fork; see the [pion/sctp releases](https://github.com/pion/sctp/releases) for them. The release procedure is in [docs/release.md](docs/release.md).

## v1.13.2 — 2026-12-20

### Changes

- Explicit `ActiveHeartbeat()` calls and idle probes can once again refresh round-trip timing on established associations. A matching standalone HEARTBEAT-ACK updates the retransmission timeout and RACK timing once for the latest transmitted probe. Stale and duplicate replies do not contribute samples.
- `Abort()` now stops waiting for an ABORT write when the association writer exits. Calling it after shutdown could previously spend 400 ms waiting for two flush timeouts.
- The stream documentation clarifies how to retry short reads, when writes return and which operations can block the buffered-amount callback.

### Compatibility

The public API, module path and Go 1.27 minimum are unchanged. This release updates Pion Transport to v5.1.7, `go.yaml.in/yaml/v3` to v3.0.6 and `golang.org/x/time` to v0.16.0. After updating the replacement, run `go mod tidy` to refresh indirect requirements and checksums.

```text
replace github.com/pion/sctp => github.com/the-sarge/sctp v1.13.2
```

### Platforms

This source-only release tests linux/amd64, linux/386, js/wasm and darwin/arm64. Checks for darwin/amd64 and windows/amd64 cover compilation only.

[Changes since v1.13.1](https://github.com/the-sarge/sctp/compare/v1.13.1...v1.13.2)

## v1.13.1 — 2026-12-13

### Changes

- When handshake exchanges overlap, the confirming cookie exchange now determines the peer settings. A delayed offer could previously direct a cookie retry or the first DATA packet to the wrong peer. Replies to late duplicate COOKIE ECHOs use the original exchange’s verification tag and include a CRC when that peer required one.
- The sender now selects and builds the contiguous FORWARD-TSN or I-FORWARD-TSN prefix that fits the packet in one pass.
- Recovery tests now negotiate forward support explicitly. A new regression test verifies that an association remains in SHUTDOWN-SENT when a reflected ABORT follows a stale restart COOKIE ECHO in the same packet.

### Compatibility

The public API, module path and Go 1.27 minimum are unchanged from v1.13.0. The fork selects Go 1.27.5 for its own builds and updates govulncheck to v1.11.0. Consumers can select this release without changing imports.

```text
replace github.com/pion/sctp => github.com/the-sarge/sctp v1.13.1
```

### Platforms

This source-only release tests linux/amd64, linux/386, js/wasm and darwin/arm64. Checks for darwin/amd64 and windows/amd64 cover compilation only.

[Changes since v1.13.0](https://github.com/the-sarge/sctp/compare/v1.13.0...v1.13.1)

## v1.13.0 — 2026-12-08

First release of the fork. It builds on `pion/sctp` v1.12.2 with pion's later RFC 9260 and RFC 6525 parser updates and the fork's December 2026 architecture program, which corrects congestion control, loss recovery, stream limits, stream reset, and inbound packet validation.

### Using this release

The module path stays `github.com/pion/sctp`, so `pion/webrtc/v4` and other importers compile unchanged. Select this release with a replace directive:

```text
replace github.com/pion/sctp => github.com/the-sarge/sctp v1.13.0
```

`go get github.com/the-sarge/sctp@v1.13.0` does not work, because the module declares the pion path.

### API additions

- `SetDefaultRTOInitial(time.Duration) error` sets the package-level RTO.Initial (default 1 s) for associations created afterwards. `WithRTOInitial(float64)` overrides it per association, in milliseconds. RTO.Initial also governs the T1-init and T1-cookie handshake timers.
- `ErrStreamIdentifierOutOfRange` reports a new stream or a write outside the negotiated outbound stream range.
- New parse-error sentinels for malformed chunks and parameters, including `ErrChunkHeaderInvalidLength`, `ErrCookieEchoEmpty`, `ErrDATAZeroUserData`, `ErrErrorNoCauses`, `ErrInitChunkMinLength`, `ErrSackGapBlockInvalidRange`, and the RE-CONFIG and FORWARD TSN length and combination errors.

No exported identifier was removed or changed signature.

### Behaviour changes

- **Packet validation.** Every received packet is checked against the association's verification tag and port pair (RFC 9260 §8.5), not only after a restart. A reflected ABORT is discarded until the peer's verification tag is known. Packets that previously reached the association are now silently discarded.
- **Stricter parsing.** Chunks and parameters that violate RFC 9260 or RFC 6525 length and combination rules are rejected instead of accepted.
- **Stream limits.** Outbound and inbound stream counts are negotiated per direction. Opening or writing to a stream outside the outbound range fails with `ErrStreamIdentifierOutOfRange`. DATA on an out-of-range inbound stream draws an Invalid Stream Identifier ERROR and is never delivered.
- **Stream reset.** Inbound resets apply to the affected stream instances and complete on FORWARD TSN progress. Outgoing resets bind to the closing stream instance.
- **Congestion control and loss recovery.** Passive associations initialize the slow-start threshold, and every T3-rtx timeout resets `partial_bytes_acked`. Fast Recovery exits at the highest outstanding TSN. RACK judges timer loss by elapsed time, keeps its reordering window across completed recovery periods, and initializes its watermark on first delivery. Exponential backoff survives very small RTOs. Timer expiries are decided under the association lock.
- **Acknowledgement and bundling.** Duplicate TSNs are reported and duplicate DATA is acknowledged immediately. SACK, SHUTDOWN, reset results, ERROR replies and SACK-triggered forward recovery are bundled when a received packet completes.
- **Partial reliability.** Timed abandonment is measured against a stable message lifetime, and the reliability policy comes from the stream instance that produced the message.
- **Writes and lifecycle.** Empty writes complete correctly. A blocking-write reservation is released after a marker-only drain. A failed handshake closes its transport before `Client` or `Server` returns. RTO bounds are validated on every configuration path, and interleaving setup is atomic.

### Compatibility

- Requires Go 1.27 (pion v1.12.2 required Go 1.24). Depends on `github.com/pion/transport/v5` v5.1.6.
- The exported API is a strict superset of `pion/sctp` v1.12.2. Applications that relied on lax packet validation, or on writing outside the peer's negotiated stream range, will see different behaviour.
- The fork's `v1.x` tags share a number space with upstream: `the-sarge/sctp` v1.13.0 is not `pion/sctp` v1.13.0.

### Platforms

Source-only release: no binary artifacts and no checksums. **Tested:** linux/amd64 (required CI and deep checks, including the race detector), linux/386 and js/wasm (deep-check test lanes), and darwin/arm64 (local release gate). **Build-only:** darwin/amd64 and windows/amd64.

[Changes since pion/sctp v1.12.2](https://github.com/the-sarge/sctp/compare/v1.12.2...v1.13.0)
