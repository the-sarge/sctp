<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# Outbound DATA packet packing implementation plan

- **Date** 2026-12-05
- **Status** Implemented in P1 ([issue #14](https://github.com/the-sarge/sctp/issues/14))
- **Track** DATA packet packing, slice P1
- **Depends on** No other track or slice
- **Related** [SCTP architecture program](2026-12-05-sctp-architecture.md)
- **Normative scope** Packet placement and TLR adaptive burst accounting during outbound DATA gathering
- **Audit history** None

## Goal

Make the decision that admits a DATA or I-DATA chunk to a particular packet also determine its charge against the gather's burst allowance. An admitted chunk's packet membership must survive through serialization. Association keeps control of which chunk is eligible and what sending it does to protocol state.

## Pre-implementation shape

The line references describe the source reviewed before P1. The implemented admission and grouping operation lives in [data_packet_packer.go](../../data_packet_packer.go).

- `gatherOutbound` holds the Association lock. In established and draining states it creates one allowance and one first-send flag, then gathers ordinary retransmissions, new DATA with stream resets, and fast retransmissions in that order. Each DATA stage starts an empty packet. Priority packets, queued control packets and trailing SACK, FORWARD-TSN and shutdown handling have their own ordering. [association.go:1806–1859](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L1806)
- The three selectors separately predict where each chunk fits and how many bytes to charge. The bundler then walks the accepted chunks again to produce packets. The pending zero-window fallback has a fourth admission check. Directly passing the old bundler an oversized first chunk can emit an empty group followed by an oversized one. The production selectors guard that input. [Fast retransmission](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L1570) · [Pending DATA and probe](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4134) · [Final bundler](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4200) · [Ordinary retransmission](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4366)
- A packet has a 12-byte common header. `chunkSizeInPacket` chooses the full DATA or I-DATA header and includes alignment to four bytes. The packet serializer pads each marshaled chunk. Stream fragmentation already accounts for the negotiated chunk type and MTU. [Header and payload limits](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L77) · [Chunk sizing](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/chunk_payload_data.go#L303) · [Packet marshaling](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/packet.go#L184) · [Fragmentation](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/stream.go#L357)
- A pending chunk receives its TSN and send time when it moves to the inflight queue. Retransmission changes send count, timestamps and RACK tracking before marshaling. Partial reliability can change the abandonment state shared by fragments, affecting later eligibility. The final group must reference the original chunks under the lock. [Pending transition](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4051) · [Ordinary retransmission transition](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4395) · [Fast retransmission transition](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L1614) · [Fragment state](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/chunk_payload_data.go#L272)

## Decision

**Owner's design.** Adopt a private synchronous packing module in package `sctp`. Association creates the burst allowance for one gather from the current TLR policy. Each of the three stages uses a fresh packet group accumulator referencing that same allowance. The accumulator takes one eligible chunk at a time. Success records the original pointer in its packet and charges the allowance in the same operation. Failure leaves the packet groups, byte count, balance and first-send flag unchanged. Finish yields the accepted groups in order. Association attaches its packet header and marshals at the existing stage boundary, after caller-owned send state has been updated. A packet group may directly hold the eventual packet's chunk slice. The interface needs no callbacks, commit tokens, independently mutable placements or second grouping pass.

**Admission.** Use the chunk's existing padded size. A chunk that fits the open packet costs only its padded bytes. Opening a packet costs its padded bytes plus one common header. Equality fits. A chunk too large for an empty packet is refused before spending the first-send exception, and finishing an empty stage emits zero packets. Only a successful placement can close an open packet and begin the next. Enabled TLR charges four units per incremental wire byte. Its first accepted chunk in the gather may exceed the remaining allowance, which then saturates at zero. Later insufficient charges are refused. Disabled TLR bypasses the allowance and continues to enforce MTU. TLR phase changes, loss detection and configuration remain with Association. [Burst selection](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L5307) · [Admission policy](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L5426)

**Caller-owned behavior.** Each stage checks its own eligibility and commits each accepted chunk's send state before considering the next candidate. A placement refusal ends selection with the same accepted prefix as today. It must not pop the candidate, assign a TSN, reduce RWND, increment a send count or fast-retransmit statistic, change its timestamp/flag, or move it in RACK. Association still clears the stage-entry fast-retransmit flag at its current point, including when it selects nothing. A scheduler may record its selection during `Peek`. [Pending scheduler](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/pending_queue.go#L217) · [Fast stage entry and selection](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L1532)

| Stage | Policy Association retains |
| --- | --- |
| Ordinary retransmission | Scan TSNs in queue order for retransmit-marked chunks. Count payload bytes against the minimum of CWND and RWND. Only queue offset zero may bypass this check when RWND is smaller than its payload. A later first eligible chunk has no such exception. [Selection and probe](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4342) |
| New DATA and stream reset | Count payload bytes for CWND/RWND. Drain an encountered zero-payload stream-reset marker into the existing reset list without charging DATA bytes. If no DATA was selected and the inflight queue is empty, the fallback may admit one pending payload through MTU and TLR after a window gate stopped ordinary selection. It does not debit RWND. Preserve pending write notifications, T3/PTO timing and DATA-before-RECONFIG emission, including the reset request's sender-last-TSN. [Pending selection](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4109) · [Probe and writable notification](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L4171) · [Timers and RECONFIG](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L1472) |
| Fast retransmission | Keep existing ack, abandonment, send-count and miss-indicator checks. Its fast retransmit window counts one common header for the stage plus the padded sizes of admitted chunks. TLR charges each actual packet header. At MTU 64 and a fast window of 92, two DATA payloads of 24 bytes pass the fast-window gate and occupy two 52-byte packets when TLR allows. [Fast window](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L1537) · [Admission and bookkeeping](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association.go#L1570) |

**Rejected alternatives (do not do this).**

| Alternative | Reason | Revisit trigger |
| --- | --- | --- |
| Keep the predictors and final bundler, or share only a pure size/rollover helper | A shared formula would reduce arithmetic duplication. Callers would still have to reconstruct admitted groups in a second traversal and trust that both traversals agree. | A supported caller needs a placement forecast before it can present the actual chunk. |
| Carry one open packet across all gather stages | A retransmission and a new chunk that would fit together currently occupy separate packets. Merging them changes the wire order or header charge and can move DATA across RECONFIG. | A separately accepted wire-behavior change explicitly permits cross-stage bundling. |
| Put eligibility, probe selection, recovery policy, queues or serialization inside the packing module | These decisions depend on independently changing protocol state and per-stage ordering. They would introduce a second owner or require a broader transmitter redesign. Serializing before pending admission commits would record an unassigned TSN. | A separately accepted redesign changes ownership of outbound transmission. |

**Non-goals.** Public APIs and options, packet encoding, receive processing, congestion and recovery algorithms, fast-recovery exit point, stream scheduling, restart, shutdown, checksum policy, and cross-stage optimization are outside P1. Existing wire order, control traffic and stage-specific send accounting are preservation obligations.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Removes temporary seam |
| --- | --- | --- | --- | --- |
| P1 | New | Admission and packet grouping in the three outbound DATA stages | None | No temporary seam |

## Implementation slices

### P1 — Unify DATA packet placement and burst charging

**What it delivers.** Replace the placement predictors, pending probe's inline MTU/TLR check and final independent bundler with one private admission operation. Return or consume the resulting groups through the actual output path for each stage. Keep packet construction, marshal failures, logging and timer ordering at their existing owners. Existing tests that call an old private helper may use the new seam or construct their known one-chunk packet directly.

**Existing-work disposition.** New slice. Retain the fast-recovery exit-point work as independent of P1. Its branch supplies neither a packing implementation baseline nor a dependency. [Fast-recovery exit-point PR #4](https://github.com/the-sarge/sctp/pull/4)

**Blocked by.** None. All three selectors, the native chunk representation, packet marshaling, and TLR state already exist in package `sctp`.

**Single owner and authority completeness.** The private packing module is the only place that binds admission, packet membership and a charge. One gather-local allowance owns the balance and first-admitted flag across the three stages. Association solely owns protocol eligibility, chunk transitions, control order, TLR policy and packet addressing. There is no new durable fact, restart representation, destructive action or public authority.

**Transitional-seam budget.** None. The slice ends with one grouping path across all three producers. An existing test adapter, if retained, must delegate directly to that path and carry no separate placement logic.

**Blast radius.** The change removes three predictors and one independent re-packing traversal. It introduces a short-lived allowance and groups that live under the existing Association lock. Group references retain the same mutable chunk objects that Association already held until marshaling. The scope includes both established and draining gather branches, probe fallbacks and control interposition. No new lock, goroutine, dependency, persisted format, public option or network trust boundary is required. Allocation counts and throughput gains are unmeasured and are not acceptance criteria.

**Artifact classification.** Private admission, allowance, associated selector edits and serialization integration are shipped behavior. Existing and new Go tests are verification aids. The plan, issue, review evidence and journal are traceability metadata. No separate safety-enforcement product or maintained verification tool is required.

**Representation contract.** The guarantee is universal for native outbound `*chunkPayloadData` offered by the three selectors under the Association lock, with a configured MTU and enabled or disabled gather-local TLR. Chunk sizing is authoritative for DATA/I-DATA type, header and padding. Packet marshaling is the independent observable for lengths and TSNs. The private operation owns packet membership and charge. Selectors supply nonempty payload candidates and handle stream-reset markers separately. External wire inputs, independent charting of recovery performance and custom scheduler conformance are outside this domain. The structural inspection and E1–E4 below terminate the evidence for this guarantee.

**Contract closure.** The accepted invariant is that admitting a chunk binds one group and one incremental charge before the caller commits the corresponding send transition. Denial preserves the accepted prefix and the candidate's send state. A mismatch can move a chunk into flight and consume its retransmission opportunity without a corresponding emitted group. This lifecycle consequence crosses three independently eligible stages, two kinds of probe and a shared allowance. The bounded classes below cover their interactions without testing a Cartesian product. “Covered” identifies the evidence assigned to the implementation slice.

| Semantic class | Expected disposition | Enforcement owner | Evidence | Status |
| --- | --- | --- | --- | --- |
| Empty group, append, exact fit and rollover | Admit in order with one header per actual packet and four-byte chunk padding | Stage accumulator | E1 | Covered |
| Too large for an empty packet, or insufficient balance after the exception was used | Refuse without a charge, empty group or candidate send mutation | Accumulator at the admission point, selector gates its send transition on success | E1 and existing selector denial tests | Covered |
| TLR disabled, first accepted chunk over budget, subsequent stage charge | Bypass budget only when disabled. When enabled, allow the first accepted chunk once, share the remaining balance, and start a fresh group in each stage | Gather-local allowance and stage accumulator | E1, E2 and existing first-send test | Covered |
| Queued reset or other control at a DATA stage boundary | Emit control at the Association's existing position with zero DATA charge | Association gather and pending selector | E2 and existing shutdown/reset tests | Covered |
| Pending empty-inflight fallback, ordinary retransmission at offset zero or a later offset | Observe the distinct payload-window exceptions and charge an admitted probe as DATA | Corresponding selector for eligibility, accumulator for admission | E3 | Covered |
| Multi-packet fast retransmission | Apply its one-header window cap in addition to the per-wire-packet TLR charge | Fast selector and stage accumulator respectively | E4 | Covered |
| External packet decoding or changing fast-recovery exit policy | Outside the accepted invariant | Existing owners | No new evidence | Non-goal |

**Evidence budget and TDD.** Start with the following behavior through the current gather or selector seams. Use ordinary test fixtures and existing tests where they already discriminate the condition. Add only the missing cases. E1 may move down to the private packing seam once it exists. One named test group per E1–E4 is enough.

1. **E1, placement and refusal.** Compare marshaled packet lengths and chunk order to incremental charges. At MTU 64, DATA(8) and I-DATA(8) fill 64 bytes exactly. A one-byte DATA payload then requires 32 more bytes including padding and a new header. Cover an allowed rollover and a refusal at rollover. Offer a first oversized candidate before a fitting first candidate and verify the exception remains available. The existing first-send test checks the saturating debit. This seam catches arithmetic and refusal effects but cannot establish selector eligibility.
2. **E2, real gather.** Arrange an ordinary retransmission, a pending new chunk and reset marker, and an eligible fast retransmission. Decode the output and assert ordered TSNs, DATA grouping by stage, RECONFIG position and sender-last-TSN. Use a sufficient allowance and a balance sufficient for only the first two DATA stages. The second case must still emit control and must preserve the denied fast candidate's send count and statistics. This catches a reset allowance or shared open packet that isolated packer tests would miss.
3. **E3, probes.** Exercise the new-data fallback with an empty inflight queue and insufficient receive window, observing one chunk, unchanged RWND and a DATA charge. For ordinary retransmission, compare insufficient RWND at offset zero with a later first eligible chunk after an unmarked earlier TSN. Retain the packed prefix and retransmit flag on denial. These tests inspect queue, allowance and send transitions that packet lengths alone cannot show.
4. **E4, fast window and wire charge.** At MTU 64, a fast window of 92 and two 24-byte DATA payloads, verify both 52-byte packets with sufficient allowance. A TLR balance that pays for just the first packet must leave the second candidate's counters and RACK/send state intact. The existing fast-window test exercises the larger association flow.

**Terminating rule.** E1–E4, the named preservation tests, inspection of the three real callers and exact-head validation below discharge P1. Budget zero guard mutations, extra timing repetitions, added platforms, benchmarks or hosted experiments. Existing CI configurations still apply. Review uses one initial full-panel review and at most one replacement under the shared policy.

**Dispatch context budget.** Supply this exact P1 heading, its decision and E1–E4, the program's binding rules, the cited Association functions and DATA sizing/marshal functions, and the adjacent existing tests at [`association_test.go:6799`](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association_test.go#L6799) and [`7686–8067`](https://github.com/the-sarge/sctp/blob/d86a8106408b09a25b14e66dee2ad50a8a1eece3/association_test.go#L7686-L8067). Include a governing diff only if relevant changes have landed since the cited source shape. The mutable decisions are in one synchronous gather, covering three selectors, a single charging rule and one output representation. A fresh implementer can read those functions and finish the review fixes without a repository-wide lifecycle redesign.

**Slice decision audit.** Splitting by send path would permit green intermediate revisions, but would retain two authorities for group membership and shared-allowance accounting until the last selector migrated. The same shallow interface would have to be reviewed against the remaining selectors in each slice. The state owner's complete design fits P1 and removes that transitional obligation in one revision. Revisit a split if the implemented accumulator requires a cross-context handoff or a selector outside the bounded paths. Merging another track or the fast-recovery exit-point work would mix an independent protocol decision into the packet-placement contract. Revisit a merge only if a supported producer cannot call the packing seam without a separately owned change. No blocking edge is necessary.

**Stop conditions.** Stop for a design decision if the change requires cross-stage bundling, moving the send transition or marshalling outside the Association lock, changing scheduler/queue semantics, or changing recovery/control behavior to make placement work. A new supported DATA producer or a supported chunk whose wire type or size changes between admission and marshal invalidates the bounded representation. Return to the shared precise-root comparison for repeated review or verification findings and re-audit before enlarging P1.

## Acceptance criteria

- [x] The three DATA gather stages and the pending probe use the same admission rule. No stage predicts the grouping that another routine recomputes. Review the production call paths and observe the packets in E1 and E2.
- [x] For the representation above, successful placement accounts for the padded chunk and the common header of each new group. MTU overflow and exhausted active allowance preserve the accepted prefix, the balance, and the candidate's send state. E1–E4 and the existing budget tests exercise these cases.
- [x] One gather owns the first-send exception and remaining allowance. Per-stage groups, control/reset order, window accounting, probe selection, and send-state mutation order retain the documented behavior. Check E2–E4 and the existing draining, TLR and recovery tests.

## Validation gates

Use `TestDataPacking` as the prefix for new E1–E4 groups. Run `go test . -run 'Test(DataPacking|DataChunkBundlingIntoPacket|TLR_|PopPendingDataChunksToSend_|GetDataPacketsToRetransmit_|GatherOutboundFastRetransmissionPackets_|AssociationFastRtxWnd|AssociationShutdownDrainsPendingData|AssociationShutdownAdvancesAfterPendingStreamReset)'`. Preserve the relevant assertions when adapting private test entry points. Certify the exact final head with `go test ./...` and `go vet ./...`, or the repository's documented equivalent if it has changed. Use the repository's existing required hosted checks on that same head. [Repository test workflow](../../.github/workflows/test.yaml)

## Operating discipline

The shared review-loop and contract-closure baselines supplied by `$implement-architecture-slice` govern P1. Use existing repository overlays if present and the shared design-cost reference for a scoped re-audit. Independently disposition findings, keep the full RAS panel, certify the reviewed head locally, observe same-head hosted checks, diagnose failures before rerunning, verify the base before merge, then record the development-journal completion account and update issue and OmniFocus pointers.
