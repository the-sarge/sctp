<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# SCTP architecture program · December 5, 2026

The fork's default branch is the publication target. This index identifies the accepted tracks and their dependencies. Each linked plan owns its implementation contracts. The program tracker owns the live issue mapping, readiness labels and completion state. Initial tracker and parent issue links are pending publication. Source line references in the initial plans identify the [reviewed SCTP source tree](https://github.com/the-sarge/sctp/tree/c46f2f75941ccffe4ba117363fb09daf8d9ce0f1). Use the cited function names if later changes shift line numbers.

## Tracks and dependencies

| Track | Normative plan | Slices and genuine blockers | Initial frontier | Size |
| --- | --- | --- | --- | --- |
| L · Directional stream limits | [Stream limits](2026-12-05-stream-limits.md) | L1 establishes usable counts. L2 uses them for local open/write admission. L3 uses them for incoming DATA admission. L2 and L3 each depend on L1. | L1 | 3 PRs |
| R · Inbound stream reset and reopening | [Inbound stream reset](2026-12-05-inbound-stream-reset.md) | R1 corrects the completed all-stream reset. R2 preserves that contract when it takes ownership of saved receive progress. R2 depends on R1. | R1 | 2 PRs |
| P · DATA packet packing | [DATA packing](2026-12-05-data-packing.md) | P1 owns chunk placement and its charge within the existing send stages. | P1 | 1 PR |

Start with L1. Correctness work on stream limits and reset earns priority over the independent packing refactor. L1, R1 and P1 can start in parallel in separate worktrees. There are no cross-track blocking edges. After L1 merges, L2 and L3 can proceed independently. L2 and R2 touch stream opening for different reasons, and L3 and R1 touch receive handling. If concurrent edits meet, rebase and verify the affected stream behavior on the combined base before merge. File overlap alone does not create an issue dependency.

## Outcome closed without code

Keep ordinary selective acknowledgment (SACK) and shutdown completion explicit. They already share [acknowledgment processing](../../association.go) at `association.go:3259` and `association.go:3323`. SACK can change the advertised window and retransmission timer before recovery runs. Shutdown closes write admission before a released-buffer callback can reenter at `association.go:3563`. The example at `association_test.go:1286` exercises this observable order. **Do not do this:** combine the handlers into a single completion pipeline. **Revisit if:** a concrete recovery change requires the same final calls to change together. At that point consider sharing only those calls in their current positions. This outcome has no implementation parent or child.

## Operating discipline

Each audited slice maps to one child issue, one intended PR and one OmniFocus task. Dispatch a verified frontier child to a fresh context with `$implement-architecture-slice`. Pin its plan to the reachable default-branch commit recorded on the child. Track parents and the program tracker are administrative pointers.

The [shared review loop](https://github.com/the-sarge/skills/blob/main/_shared/REVIEW-LOOP.md), [contract closure](https://github.com/the-sarge/skills/blob/main/_shared/CONTRACT-CLOSURE.md) and [design cost](https://github.com/the-sarge/skills/blob/main/_shared/DESIGN-COST.md) govern. Use the installed skill copies in an implementation session. This repository has no additional review-loop or contract-closure overlay at program publication. Apply the fork's live review and hosted-check requirements to the exact code head. The fork uses its own workflows and has no portfolio `ci.yml` at publication. Verify applicable checks, actual branch rules and base freshness before merging. Diagnose a failed check before retrying it.

The plans name state owners, supported representations, semantic cases, bounded evidence and approach-level stops. A change to the accepted representation, owner, topology, product outcome, or one-PR scope requires a fresh decision or handoff. After each merge, record the dev-journal completion account, update GitHub and OmniFocus, and then complete the corresponding slice task. Keep execution receipts in the review and journal, outside the normative plans. Administrative readiness is separate from exact-head certification.
