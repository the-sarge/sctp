<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# Incoming I-DATA progress

When RFC 8260 user message interleaving (`I-DATA`) is negotiated, this receiver delivers whole messages through `Stream.Read` and `Stream.ReadSCTP`. To avoid a circular receive-buffer wait against this receiver, a peer sender must keep its **message overlap** within this receiver's configured capacity (`Config.MaxReceiveBufferSize` / `WithMaxReceiveBufferSize`, default `1,048,576` bytes).

## Why interleaved fragments can stall

Receive credit (`a_rwnd`) is this receiver's configured `MaxReceiveBufferSize` minus all user-payload bytes currently retained in registered stream reassembly queues across the association, clamped at zero. During an association generation, receive credit is restored when a complete message is consumed by `Read` or `ReadSCTP`, when a negotiated `I-FORWARD-TSN` skips an incomplete message, or when a performed inbound stream reset (`RE-CONFIG`) detaches a stream.

Consider a receiver configured with `MaxReceiveBufferSize = 4,096` bytes and a peer sending two reliable `3,072`-byte messages on distinct streams (`A` and `B`), each split into three `1,024`-byte `I-DATA` fragments:

1. The peer assigns TSNs `100` through `103` in alternating order `A0, B0, A1, B1`.
2. The receiver retains `2,048` bytes for `A` and `2,048` bytes for `B` (`4,096` bytes total) and advertises zero receive credit. Neither message is complete, so neither `Read` nor `ReadSCTP` can free space.
3. The peer sends `A2` as fresh TSN `104`. Because receive credit is zero and there is no higher held TSN above the received cumulative TSN (`103`) to make `104` a gap fill, the receiver refuses it without recording or delivering it.
4. Repeating zero-window probes for `104` or acknowledging earlier TSNs cannot complete either message. Waiting readers and graceful shutdown can both stall.

## Incoming workload rule

**Message overlap** (see [GLOSSARY.md](../GLOSSARY.md#sending)) is the sum of the full user-payload lengths of all messages whose original TSN assignments span the same position in original TSN assignment order within one association generation, from a message's first TSN assignment through assignment of its last remaining fragment inclusive. An unfragmented message counts at its own assignment position.

Count message overlap independently of wire arrival order, TSN wrap, `B`/`E` fragment flags, retransmissions, and acknowledgements. A started message whose remaining fragments are never assigned continues to count at every later position in that association generation. For example, assigning one `2,048`-byte half of each of two `4,096`-byte messages already creates a message overlap of `8,192` bytes at the second assignment, even if both tails remain unsent.

**Sufficient bound.** Let `B` be this receiver's configured `MaxReceiveBufferSize`. Keeping message overlap at or below `B` for individually fitting `I-DATA` messages is sufficient to rule out the circular receive-buffer wait. A peer sender derives its bound from this receiver's initial advertised receive credit in the winning handshake exchange (`INIT` or `INIT ACK`), assuming usable receive capacity remains at least that advertised amount. Subsequent SACK `a_rwnd` updates govern live flow control and do not change the message-overlap bound.

The bound is sufficient, not a strict minimum capacity. For example, at `MaxReceiveBufferSize = 5,120` bytes, two `3,072`-byte messages split into `1,024`-byte fragments can finish in `A, B, A, B, A, B` order despite peak message overlap of `6,144` bytes: after `A, B, A, B` (`4,096` bytes retained, `1,024` bytes of receive credit remaining), the fifth fragment completes `A`, and reading `A` frees space before `B`'s final fragment. At `6,144` bytes, the same two messages stay within `B` regardless of read timing between fragments.

### Required assumptions

The overlap bound prevents circular receive-buffer waits under the following conditions:

- Usable receive capacity remains at least the initial receive credit advertised in the winning handshake exchange. When using SNAP (`WithSNAP`), pass the same `MaxReceiveBufferSize` to `GenerateOutOfBandToken` and to association creation (`ClientWithOptions` or `ClientContext` on both endpoints); advertising a larger receive credit in the out-of-band token than the association's configured `MaxReceiveBufferSize` lets a compliant peer exceed actual receive capacity and stall.
- Streams and messages are valid and admitted, and every fragment is nonempty (empty `DATA` or `I-DATA` triggers a No User Data `ABORT`).
- The transport continues to deliver packets, and lost TSNs are repaired by retransmission or skipped with negotiated `I-FORWARD-TSN`.
- The peer scheduler continues to offer data under the protocol, including zero-window probes, and eligible scheduling eventually makes progress.
- The local application accepts incoming streams (`Association.AcceptStream`) and consumes readable messages (`Stream.Read` or `Stream.ReadSCTP`).
- No other limit is exhausted, including the per-stream reassembly cap (`WithMaxReassemblyQueueEntries`, disabled when `0`) and the MID and TSN horizons.
- For ordered `I-DATA`, earlier MIDs on the same stream sequence finish TSN assignment before later MIDs, with no unresolved predecessor outside the traffic (including across stream reset or stream reuse). Completed ordered successors retained behind a missing predecessor hold reassembly bytes and defeat the overlap bound.

Why this holds: at any gap-free prefix after all readable messages have been consumed, every remaining retained message is incomplete and lacks at least one byte. When the sum of their full lengths is at most `B`, their combined retained bytes are strictly below `B` whenever any remain. Positive receive credit then allows the next fragment to be admitted.

This guarantee applies to reliable delivery absent terminal events and makes no latency promise. Partial reliability preserves its existing `I-FORWARD-TSN` skip semantics. Independent head-of-line waits remain outside the rule.

## Receive admission and recovery

This receiver keeps its existing whole-message read and receive-credit rules with no overrun reserve, hidden payload store, or terminal stall error:

- **Whole-message reads and short-buffer retry.** `Stream.Read` and `Stream.ReadSCTP` deliver complete messages only. When the caller's buffer is too small, they return the required message length and `io.ErrShortBuffer` while leaving the message queued and its bytes counted against receive credit until a retry consumes it (unless a performed inbound stream reset detaches the stream or an accepted peer restart discards unread messages). Between retries, a newly available unordered message can also take priority over an ordered one.
- **Positive receive credit.** When `a_rwnd > 0`, a fresh TSN is admitted even if that fragment's payload exceeds the remaining positive credit; receive credit clamps to `0` until retained bytes drop below `MaxReceiveBufferSize`.
- **Zero receive credit.** When `a_rwnd == 0`, a fresh TSN above the highest held TSN (or any fresh TSN when no TSN is held above the received cumulative TSN) is refused without recording or delivery. Because refusal does not record the TSN, a later retry remains a fresh TSN while it stays above the received cumulative TSN, within the TSN horizon, and still unrecorded; if a later `I-FORWARD-TSN` advances the received cumulative TSN through that TSN, a delayed copy is classified as a duplicate TSN instead. A missing fresh TSN strictly below the highest held TSN is still admitted so a gap can close and complete retained messages.
- **No permanent-failure detector.** Outside the overlap bound, unsupported traffic can wait indefinitely. Refusing a fresh TSN at zero credit does not abort the association or fail the stream, because the receiver cannot prove that no read, gap fill, peer skip, inbound stream reset, or other recovery in this association remains possible. An identical reliable-looking prefix (`A, B, A, B` at `4,096` bytes followed by a refused retry of `A`'s TSN `104`) can still recover when a negotiated `I-FORWARD-TSN` through `104` skips `A`'s MID, frees `A`'s retained bytes, and lets `B`'s TSN `105` complete and be read.

## Mixed-version and peer limits

The message-overlap bound is a sender-side workload rule measured against this receiver's configured `MaxReceiveBufferSize`. An unchanged or un-upgraded interleaving peer can violate the bound whenever its sender scheduler starts competing messages without enforcing overlap admission. For example, against `MaxReceiveBufferSize = 4,096` bytes, starting the second `3,072`-byte message alongside the first already creates `6,144` bytes of message overlap at the second assignment.

Symmetric protection requires both peers' senders to keep message overlap within the remote endpoint's initial advertised receive credit from the winning handshake exchange (with each receiver's configured `MaxReceiveBufferSize` at least that advertised amount, including across `GenerateOutOfBandToken` and `WithSNAP`). In this library, the built-in outbound `I-DATA` schedulers — the default and explicitly configured weighted fair queueing scheduler (`WithInterleavingWeightedFairQueueingScheduler` / `WithInterleavingWeightedFairQueueingWeight`) and the round-robin scheduler (`WithInterleavingRoundRobinScheduler`) — enforce the message-overlap bound locally for individually fitting messages; messages larger than the peer's initial advertised receive credit remain accepted within `MaxMessageSize`, run alone once no other message is active, and can still stall themselves, queued work, and graceful shutdown against a whole-message receiver. Custom schedulers (`WithInterleavingStreamSchedulerFactory`) do not yet enforce the bound locally. When interoperating with peers that do not bound overlap, either bound concurrent interleaved message overlap at the sending application or size `WithMaxReceiveBufferSize` for the worst-case concurrent overlap your workload produces.
