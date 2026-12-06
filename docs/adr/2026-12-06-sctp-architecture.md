<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# SCTP architecture program · December 6, 2026

The fork's default branch is the publication target. This index identifies the accepted tracks of the program that implements the [December 6 architecture review](2026-12-06-architecture-review.md) and the slice-level dependencies between them. Each linked plan owns its implementation contracts. The program tracker owns the live issue mapping, readiness labels and completion state. Tracker and parent issue links are pending publication. Source line references in the plans identify the [reviewed SCTP source tree](https://github.com/the-sarge/sctp/tree/b45e177d86c8ff5cd8cc673ed89977a3f092a44a). Use the cited function names if later changes shift line numbers.

## Tracks and dependencies

| Track | Normative plan | Review items | Slices | Initial frontier | Size |
| --- | --- | --- | --- | --- | --- |
| X · Outbound stream instance identity | [Outbound stream identity](2026-12-06-outbound-stream-identity.md) | B1, D1, R5, R6 | X1 policy through the producing instance · X2a resets complete against the closing instance · X2b number nonempty writes at queue admission · X2c sequence suspension by parking writes and markers (X2a, X2b) · X3 stream owns its fields (X1, X2c, A1) · X4 outgoing reset owner (X2c, K1) | X1, X2a, X2b | 6 PRs |
| A · Outbound abandonment and TSN ledger | [Outbound abandonment and ledger](2026-12-06-outbound-abandonment-ledger.md) | B8, B9, D2, D3, R3 | A1 timed abandonment by message lifetime (X1) · A2 advanced peer ack point lower bound · A3a ledger owns assignment and the abandoned walk (A1, A2) · A3b ledger applies acknowledgements (A3a, K1) · A3c ledger storage behind its operations (A3b) | A2 | 5 PRs |
| K · Timer expiry and RACK | [Timer expiry and RACK](2026-12-06-timer-expiry-rack.md) | B3, B6, [issue #17](https://github.com/the-sarge/sctp/issues/17), R8 | K1 retransmission and delayed-ack expiries under the association lock · K2 RACK and PTO deadlines under the association lock · K3 RACK timer judges elapsed time (K2) · K4 reordering-window persistence counts completed recoveries (K3) · K5 RACK loss detector, optional (K3, K4, C3) | K1, K2 | 4 PRs plus 1 optional |
| C · Congestion window and burst mitigation | [Congestion recovery](2026-12-06-congestion-recovery.md) | B5, [issue #16](https://github.com/the-sarge/sctp/issues/16), R4, R2 | C1 passive slow-start threshold and timeout reset · C2 Fast Recovery exit point and per-SACK miss counting · C3 congestion window controller (C1, C2, A3b) · C4 burst mitigation module | C1, C2, C4 | 4 PRs |
| N · Inbound TSN accounting | [Inbound TSN](2026-12-06-inbound-tsn.md) | B2, R7 | N1 duplicate reports and immediate acknowledgement · N3 stale-forward acknowledgement at packet completion · N2 inbound TSN ledger (N1, N3) | N1, N3 | 3 PRs |
| G · Configuration and establishment | [Configuration and establishment](2026-12-06-configuration-establishment.md) | B4, B7, R1 | G1 retransmission-timeout bounds · G2 atomic interleaving setup · G3 restart cookie sealer | G1, G2, G3 | 3 PRs |

Cross-track blocking edges: A1 on X1 (A1's pre-placement eligibility check uses the policy resolution X1 introduces); X3 on A1 (the stream's expiry query follows the message lifetime A1 defines); X4 and A3b on K1 (both assume validated retransmission-timer expiries); C3 on A3b (the review record places the controller's acknowledgement call after the ledger's `applySack`); K5 on C3 (its recovery input reads the controller's Fast Recovery state). Every other edge is inside a track.

The review record's Sequence is carried as slice edges where its stated reason touches a slice. Prerequisites the record states for a whole item that are not carried to every slice, with the reason:

- Review item R6 after R5: X4 has no edge on X3. X3 adds the stream constructor, `restartTo`, `endReads` and the abandonment queries, none of which X4 uses; X4 uses X2c's release path and the existing `resetOutgoingStreamSequenceNumbers`.
- Review item R6 after R3: X4 has no ledger edge. It only takes the last assigned TSN as an argument the association computes, so the ledger's ownership of that fact changes no X4 interface.
- Review item R3 after B1: the ledger slices follow B1's policy half (X1, through A1) and not its reset half (X2a, X2b, X2c), which changes no ledger state.
- Review item R3 after B3: only A3b, which moves acknowledgement mutation relative to T3-rtx cancellation, waits on K1. A3a moves assignment and the abandoned walk, which no timer expiry reorders.
- B6 after B3: K3 waits on K2, the RACK and PTO half of B3. K1 covers the retransmission and delayed-ack timers, which the RACK timer pass does not use.
- Review item R4 after R3: C3 waits on A3b, which delivers `applySack`. A3c only removes direct storage access and adds no behavior C3 uses.

File overlap alone is not a dependency. Where two slices edit the same function, rebase and verify the combined behavior on the later base before merge. Known overlaps: the T3-rtx timeout branch (K1, C1, C3, A1, A3a, A3b), the third-miss branch (C2, C4), the Fast Recovery end sites (C2, C3, K4, A3b), `restartAssociation` (X2c, X3, X4, A3a, C1, C3, C4, G3, K3, K4, N2) and `rtx_timer.go` (K1, G1).

Fourteen slices start in parallel: X1, X2a, X2b, A2, K1, K2, C1, C2, C4, N1, N3, G1, G2 and G3. Correctness fixes earn priority over the deepening slices. Start with X1 and K1, which unblock the longest chains (X1 → A1 → A3a → A3b → C3, and K1 → A3b and X4), then N1 for its RFC 9260 MUST. Deepening slices (X3, X4, A3a–A3c, C3, C4, K5, N2, G3) preserve behavior, and the review record's Sequence orders them after the fixes they build on. The prefactor X2b also preserves behavior and sits on the frontier.

## Outcomes closed without code

The [review record](2026-12-06-architecture-review.md#outcomes-closed-without-code) lists seven outcomes closed without code, each with its revisit trigger: the shutdown sequencer, a unified timer set with an injected clock, a typed backlog entry for the reset marker, merging burst mitigation with the congestion window, sealing the ordinary state cookie, replacing the read-deadline goroutine, and a running receive-credit counter. The configuration default layers stay. The December 5 program's closed outcome also stands: ordinary SACK and shutdown completion stay explicit. None of these has an implementation parent or child.

## Operating discipline

Each audited slice maps to one child issue, one intended PR and one OmniFocus task. Dispatch a verified frontier child to a fresh context with `$implement-architecture-slice`. Pin its plan to the reachable default-branch commit recorded on the child. Track parents and the program tracker are administrative pointers.

The [shared review loop](https://github.com/the-sarge/skills/blob/main/_shared/REVIEW-LOOP.md), [contract closure](https://github.com/the-sarge/skills/blob/main/_shared/CONTRACT-CLOSURE.md) and [design cost](https://github.com/the-sarge/skills/blob/main/_shared/DESIGN-COST.md) govern. Use the installed skill copies in an implementation session. This repository has no additional review-loop or contract-closure overlay. Apply the fork's live review and hosted-check requirements to the exact code head. The fork uses its own workflows and has no portfolio `ci.yml`. Verify applicable checks, actual branch rules and base freshness before merging. Diagnose a failed check before retrying it.

Every fix slice's first commit is a test that fails on its base. Deepening slices preserve behavior; where an existing test seeds state the real path cannot reach, replace it at the new interface rather than keeping both. Each slice names its state owners, supported representation, semantic cases, bounded evidence and approach-level stops. A change to the accepted representation, owner, topology, product outcome, or one-PR scope requires a fresh decision or handoff. Domain terms follow [GLOSSARY.md](../../GLOSSARY.md).

After each merge, record the dev-journal completion account, update GitHub and OmniFocus, and then complete the corresponding slice task. Keep execution receipts in the review and journal, outside the normative plans. Administrative readiness is separate from exact-head certification.
