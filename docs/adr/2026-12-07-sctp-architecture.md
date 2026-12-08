<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# SCTP architecture program · December 7, 2026

The fork's default branch is the publication target. This index identifies the accepted tracks of the program that implements the [December 7 architecture review](2026-12-07-architecture-review.md) and the slice-level dependencies between them. Each linked plan owns its implementation contracts. The program tracker owns the live issue mapping, readiness labels and completion state. The program tracker is [issue #111](https://github.com/the-sarge/sctp/issues/111). Source line references in the plans identify the [implementation baseline](https://github.com/the-sarge/sctp/tree/794d30844e5d3376ed99df799a3ddebf482624bc), except those of track P, which identify [`626f52d`](https://github.com/the-sarge/sctp/tree/626f52df0f52291241a6ce00627f99a3f7453253), the head when it was added. Use the cited function names if later changes shift line numbers.

## Tracks and dependencies

| Track | Normative plan | Review candidate | Slices | Initial frontier | Size |
| --- | --- | --- | --- | --- | --- |
| S · Settings resolution | [Settings resolution](2026-12-07-settings-resolution.md) | Settings resolution | S1 one merge and one build pipeline · S2 resolved settings value for the constructor (S1) | S1 | 2 PRs |
| T · Association test driver | [Association test driver](2026-12-07-association-test-driver.md) | Association test driver | T1 establishment step and shared established fixture · T2 remaining fixtures through the driver (T1) · T3 base test constructor and inline establishment through the driver (T1) | T1 | 3 PRs |
| W · Blocking-write gate | [Blocking-write gate](2026-12-07-blocking-write-gate.md) | Blocking-write gate | W1 observe blocking write through public writes · W2 blocking-write gate (W1) | W1 | 2 PRs |
| H · Inbound packet obligations | [Inbound packet obligations](2026-12-07-inbound-packet-obligations.md) | Inbound packet obligations | H1 every received packet opens the owner · H2 producers state obligations through the owner (H1) · H3 acknowledgement triggers move behind the owner (H2) | H1 | 3 PRs |
| M · DATA transmission stages | [DATA transmission stages](2026-12-07-data-transmission-stages.md) | DATA transmission stages, reduced to a prefactor | M1 write the DATA stage sequence once | M1 | 1 PR |
| P · Generation state | [Generation state](2026-12-07-generation-state.md) | Per-generation association state defined once, deferred by the review | P1 write the generation state once | P1 | 1 PR |

There are no cross-track blocking edges. Every edge is inside a track, and each is stated with its reason in the track's plan. Track P was added to the program once tracks H and S had merged, which was the review's condition for re-evaluating its candidate; it waits on no open slice.

The review record's Sequence is a recommended order, not a set of edges. It puts track T's first slice early because the shared fixture shortens the characterization tests of later slices; no later slice requires it.

File overlap alone is not a dependency. Where two slices edit the same function, rebase and verify the combined behavior on the later base before merge. Known overlaps: `gatherOutbound` (M1, H1, H2, and W2 through `popPendingDataChunksToSend`), `restartAssociation` (W2, H1, H3, P1), `Shutdown` (W2, H1, H2), `handleShutdown` (W2, H2), the association constructor (S2, W2, P1) with `initWithOutOfBandTokens` beside it (T1), `association_options_test.go` (S1, S2, W1, T3), and the test fixtures that track T restructures and the tests of tracks S and W call.

Five slices have no blocking slice: S1, T1, W1, H1 and M1. Start with S1, T1 and W1. W1 and W2 protect the path the known consumer uses on every send. H1 → H2 → H3 is the longest chain, and the remaining scope of [issue #28](https://github.com/the-sarge/sctp/issues/28) follows H2. P1, added later, has no blocking slice.

## Existing work

[PR #109 — Bundle SACK-triggered FORWARD-TSN recovery with control replies](https://github.com/the-sarge/sctp/pull/109) is an open draft for issue #28. The [review record](2026-12-07-architecture-review.md#existing-work) holds its evaluation and the recommended disposition, which is the operator's decision. No slice waits on it. H1 and M1 are written against the implementation baseline and edit code it rewrites. Each slice of track H stops for a fresh audit if PR #109, a successor to it or the packet-completion-only fallback for issue #28 has merged and changes the inbound packet owner or a function the slice edits. M1 stops for a fresh audit if the lines it extracts differ from the baseline, and the DATA transmission stages plan states when track M closes with no slice instead. The program tracker records whether H1 and M1 are released for dispatch. S1, S2, T1, T2, T3, W1 and W2 are unaffected beyond file overlap. PR #109 also adds two resets to `restartAssociation`; the [generation state plan](2026-12-07-generation-state.md) states how P1 absorbs them if PR #109 merges first, and P1 does not wait on it.

## Outcomes closed or deferred without code

The [review record](2026-12-07-architecture-review.md#outcomes-closed-without-code) lists seven outcomes closed without code, each with its revisit trigger: a termination owner, a miss-indication detector, stream callbacks invoked only after the association has finished reacting, the send backlog as the single entry point for writes, a gather that only decides, shared packet and send helper sets for tests, and an inbound reset responder. It [defers](2026-12-07-architecture-review.md#deferred) two candidates. The first, per-generation association state defined once, was re-evaluated after tracks H and S merged and is now track P. The second, an inbound reset responder, was re-evaluated at `4d5a223` once track H had merged and PR #142 had closed issue #28, and is closed without code. It records one [observation outside this program](2026-12-07-architecture-review.md#observation-outside-this-program) for separate triage. None of the remaining outcomes has an implementation parent or child. The outcomes closed by the December 5 and December 6 programs stand, apart from the one amendment the review record states.

## Operating discipline

Each audited slice maps to one child issue, one intended PR and one OmniFocus task. Dispatch a verified frontier child to a fresh context with `$implement-architecture-slice`. Pin its plan to the reachable default-branch commit recorded on the child. Track parents and the program tracker are administrative pointers.

The [shared review loop](https://github.com/the-sarge/skills/blob/main/_shared/REVIEW-LOOP.md), [contract closure](https://github.com/the-sarge/skills/blob/main/_shared/CONTRACT-CLOSURE.md) and [design cost](https://github.com/the-sarge/skills/blob/main/_shared/DESIGN-COST.md) govern. Use the installed skill copies in an implementation session. This repository has no additional review-loop or contract-closure overlay. Run `task preflight` on the exact code head and keep its head and base receipt. The hosted workflow is `.github/workflows/ci.yml`, whose `ci-required` job runs `task ci`. Verify applicable checks, actual branch rules and base freshness before merging. Diagnose a failed check before retrying it.

Every slice of this program is a deepening or a prefactor and preserves behavior. Each shows preservation evidence that passes on its own base, as its plan states: a first-commit characterization test where the plan specifies one, the existing tests that call the fixtures for T2 and T3, and W1's merged tests for W2, whose gate tests arrive with the gate. Where an existing test seeds state the real path cannot reach, replace it at the new interface rather than keeping both. Each slice names its state owners, supported representation, semantic cases, bounded evidence and approach-level stops. A change to the accepted representation, owner, topology, product outcome, or one-PR scope requires a fresh decision or handoff. Domain terms follow [GLOSSARY.md](../../GLOSSARY.md).

After each merge, record the dev-journal completion account, update GitHub and OmniFocus, and then complete the corresponding slice task. Keep execution receipts in the review and journal, outside the normative plans. Administrative readiness is separate from exact-head certification.
