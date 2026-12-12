<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# FORWARD-TSN construction implementation plan

**Date** 2026-12-12 · **Status** Accepted for implementation · **Track** 3 of 3, FP in the [December 12 SCTP program](2026-12-12-sctp-architecture.md) · **Depends on** None.

**Normative scope** The current decision, FP1 contract, acceptance and preservation evidence, blockers and stops below. **Audit history** None for this new slice. **Related decisions** [Outbound TSN ledger, decision R3](2026-12-06-outbound-abandonment-ledger.md), [DATA packing](2026-12-05-data-packing.md) and [inbound packet obligations](2026-12-07-inbound-packet-obligations.md).

## Goal

Give sender recovery one rule for the longest contiguous FORWARD-TSN or I-FORWARD-TSN prefix that fits. Use the same decision to produce the notice, its ending TSN and its wire length. Keep requesting, placement and publication with their existing owners.

## Current shape

Verified 2026-12-12 at the [source baseline](https://github.com/the-sarge/sctp/tree/c16605b0408ca4716889e1bee8526bcb3675e1d5). Use the named functions if line numbers move.

- `sender_recovery.go:26–68` collects distinct keys to size a prefix. It discards them and `association.go:3520–3608` walks the same retained range to select SSNs or MIDs. The classic and interleaved codecs at `chunk_forward_tsn.go:43–44,89–109` and `chunk_i_forward_tsn.go:46–47,99–161` own the encoded lengths and normalization.
- `outbound_tsn_ledger.go:270–285,310–332` owns the cumulative TSN ack point, advanced peer ack point and retained data. Coverage-only questions occur at `sender_recovery.go:70–84,150–155` and `inbound_packet.go:726–767`. Actual carriers are control replies at `inbound_packet.go:747–776`, DATA at `sender_recovery.go:125–148` and standalone sends at `association.go:1670–1694`.
- In `sender_recovery_test.go:80–117` a reset plus a notice covers TSNs 101 and 102, an ordered and an unordered message on stream 1. Stream 2 at TSN 103 cannot fit. The packet is 40 bytes for classic and 52 for interleaved. In the 64-byte example at lines 749–802 the standalone and shared limits are 111 and 107 for classic, 105 and 103 for interleaved.

## Decision

**Owner's design, adopted.** Keep a synchronous, private sender decision behind `forwardLimit` and `forwardPrefix` or their direct replacements. For a given target and remaining chunk space, start after the ledger's cumulative TSN ack point and walk retained TSNs once per attempt up to the target. Do not change which TSNs the ledger permits. Stop before the first missing chunk or new entry that would exceed available space. Never jump over it to include a later free entry. No progress means the cumulative point, no notice and zero usable bytes. Existing internal sizing callers only use the point on no progress.

| Selection rule | Classic | Interleaved |
| --- | --- | --- |
| Base charge | 8 bytes | 8 bytes |
| New entry | 4 bytes per ordered stream | 8 bytes per (stream, unordered bit) |
| Repeated entry | Update greatest SSN using 16-bit serial arithmetic | Update greatest MID using 32-bit serial arithmetic |
| Unordered | Advance the TSN without an entry, including an entirely unordered range | Charge separately from ordered on the same stream |

Clamp chunk space to the unsigned 16-bit wire length before fitting. The caller already accounts for packet headers and other chunks. Use the existing wrapping comparisons and keys, including zero as a valid wrapped point. When building, retain the selected entry values as the walk proceeds and materialize from those values only. Coverage-only calls use the same admission and charging rule without creating a wire chunk. Keep classic and interleaved chunk types and the existing grouping of ordered before unordered entries for interleaving. No new ordering promise within a group. Comparing membership and actual encoded length avoids depending on Go map order.

A DATA carrier requires the complete deferred target. A compatible control reply may shorten only if it adds coverage after reservations. Standalone scheduling may select a longer prefix. Keep the current publication points, including failure handling on marshal, queued coverage snapshots, T3, original deferred deadlines and opportunities for later progress. Fitting neither publishes nor retires work. Separate coverage and construction attempts may have different space and ledger state.

**Do not do this.** Caching across attempts creates invalidation obligations after acknowledgement or a changed carrier. Always constructing a wire chunk burdens coverage-only calls. Moving fit policy into the ledger gives it packet-format responsibilities. Combining scheduling or reply-space changes obscures preservation of the existing decisions. **Revisit if** `none: rejected on merit` for these combinations. The [program index](2026-12-12-sctp-architecture.md) states when independent scheduling work merits another review.

**Non-goals.** No throughput claim, new carrier, retransmission policy, acknowledgement path, change to packet priority, public option, wire layout, codec normalization, ledger advancement, or generalized packet allocator.

## Slice graph

| Slice | Disposition | Delivery | Blocked by | Temporary seam to remove |
| --- | --- | --- | --- | --- |
| FP1 | New | Build both formats and answer coverage questions with one fit rule | None | None |

## Implementation slices

### Slice FP1 — Fit and build a single contiguous forward prefix

**Delivery and existing work.** New behavior-preserving slice. Retain the merged [sender recovery for issue #28 (PR #142)](https://github.com/the-sarge/sctp/pull/142). The closed [earlier draft (PR #109)](https://github.com/the-sarge/sctp/pull/109) relied on an older packet owner and is superseded. Do not bring back its writer or callback changes. No pending implementation or unresolved review of this fit rule. **Blocked by** None.

**Single owner and authority.** Sender recovery owns fit, membership and the corresponding selected values under the existing association lock. The outbound TSN ledger determines eligibility. Codecs encode. Existing carrier owners decide when and where to send. No new persisted authority, constructor, restart state or destructive consumer. **Transitional seams** None. Remove the redundant second scans and migrate their direct tests in this slice. A private sizing view over the same rule retains no state.

**Blast radius and artifacts.** Shipped behavior is the internal construction path in `sender_recovery.go` and replacement of the old builders in `association.go`. Direct tests and wire cases are verification aids. Plans and mirrors are process metadata. No extra safety enforcement or blocking maintained aid. Replace the second ledger walk with temporary per-distinct-entry storage scoped to one call. Preserve the existing lock, lifetimes, length cap, marshal failures, output types and queue ordering. No new worker, API, persistent or wire format, dependency or trust change. No untraced effect accepted.

**Representation contract.** Universal over the ledger's typed contiguous retained range, the current serial-number comparison domain, negotiated forward format, target and signed available byte count. The ledger owns TSNs and metadata, the sender owns selection and the existing chunk codecs own byte representation. The evidence below is finite and example-level at the wire. No claim over arbitrary decoded foreign packets or entry order inside a group.

**Contract closure.** Advancing past unrepresented data can prevent delivery, and independently reachable format, coverage and carrier paths interact. At the sender's shared fit operation a claimed point, reported length and encoded entries must describe the same longest fitting contiguous range. The rows below state the bounded families. Coverage means planned regression or preservation evidence.

| Class | Disposition and enforcement | Evidence and status |
| --- | --- | --- |
| No target progress, missing retained TSN or insufficient space | Fit stops at the current point or preceding fitted point. No empty advance | FP-A, covered, unsupported ledger corruption excluded |
| Repeated ordered key and serial wrap | Same fit admits a repeated key for free, retaining the latest serial value | FP-A, covered |
| Classic unordered only or mixed | Fit advances without charging unordered. An 8-byte header can suffice | Existing classic builder cases and mixed packet, covered |
| Both ordering modes on one interleaved stream | Fit charges two distinct entries and keeps independent MIDs | Existing interleaved and prefix cases, covered |
| New key would exceed remaining or wire space | Fit stops before that TSN. Sizing-only result agrees with building | FP-A and FP-B, covered |
| Different carriers or publication during input | Fit remains side-effect free. Caller retains full-only DATA, useful reply or standalone rules | Existing exact-fit, short-reply, deadline and callback scenarios, preservation only |

**TDD and evidence budget.** Start with characterization against the current builder and sizing seams. FP-A uses A, A, B, A across TSNs 4294967295, 0, 1, 2 with the first stream's SSN or MID wrapping to zero on the second A. With 15 classic or 23 interleaved bytes stop at TSN zero with 12 or 16 charged. With 16 or 24 bytes include all four. Check below the first required entry, no target progress and a target beyond the available tail. Compare sizing points, built membership, marshaled length and decoded point. FP-B uses one representative over-cap budget with enough distinct keys to hit the shared length clamp. Existing codec tests cover the format-specific encoding. No arbitrary randomized search.

Migrate the six direct constructor calls at `association_test.go:3086–3351` to construction with sufficient space, explicitly selecting the intended mode for each group. Preserve their expected payloads and keep those tests independent of RT1. Use the existing caller tests at `sender_recovery_test.go:32–117,569–623,749–802,956–988,1090–1145` for placement and timing that direct fit tests cannot see. Review the diff to confirm a single walk per build and no output construction for coverage-only calls. Stop after these checks and standard certification. No mutations, additional repetition, platform, timing or benchmark obligation. One fresh review and at most one ordinary replacement.

**Dispatch context and slice audit.** One fresh context receives FP1, the cited ledger and packet invariants, the two scans, three carrier sites, codecs, direct cases and named caller tests. No unresolved history or governing diff. All new decisions fit inside one synchronous calculation. **Do not do this.** Splitting by format leaves two charging rules in the shared fit path. Separating sizing and building retains the exact drift risk being removed. Merging RT1 would change both the fixtures and the algorithm under observation. **Revisit if** `none: rejected on merit` for each. Existing tests already characterize packets, so RT1 is a useful earlier change without becoming a blocking verification aid. HS1 touches a different part of the association.

**Approach stops.** Stop if preserving the fitted wire result requires a ledger or codec contract change, a new lifetime across attempts, new publication timing, changes to reservation priority or a wider recovery redesign.

## Acceptance criteria

- [ ] Sizing and construction agree on the selected TSN for the same inputs. The reported usable bytes equal the marshaled notice length on progress, with no notice on no progress.
- [ ] One rule admits keys, charges space and selects the continuous range in both formats. No building attempt rescans the retained range and coverage-only calls construct no wire chunk.
- [ ] The six direct checks and the named carrier scenarios preserve entry membership, packet sizes, callback order, outstanding progress and deadlines.

## Validation gates

Use `go test -race -run '^Test(ForwardPrefix.*|CreateI?ForwardTSN|SenderRecovery.*|OutboundTSNLedgerAdvanceAbandoned|ChunkI?ForwardTSN.*|AssociationPRForwardTSNChunkTypeMatchesInterleaving)$' .` with new cases under `TestForwardPrefix`. Run `task preflight` for the full suite and race, lint, dependency and platform checks and require `ci-required` on that head.

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern this slice. There are no `Review-loop exception:` entries in `AGENTS.md`. Apply the shared design-cost reference in any permitted re-audit. The protocols govern representation and artifact gates, finite evidence and review budgets, semantic families, approach stops across review and verification, diagnosis before reruns, local certification of the pushed head and base, hosted CI on that head, merge, the dev-journal completion account and pointer-based tracking. Keep the contract here and the live issue and task state in the tracker and OmniFocus.
