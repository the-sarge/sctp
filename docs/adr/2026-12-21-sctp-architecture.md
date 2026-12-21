<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# SCTP architecture program · December 21, 2026

**Plan decision** — Accepted. A1 addresses progress of interleaved whole messages under receive pressure. The [track plan](2026-12-21-interleaving-admission.md) is normative. The GitHub program tracker owns links, current availability, holds and assignments. Issue links pending publication.

## Scope and dependencies

| Track | Normative plan | External blockers | Size |
| --- | --- | --- | --- |
| A1 | [I-DATA admission and whole-message progress](2026-12-21-interleaving-admission.md) | None | Five independently reviewed changes |

A1.1 documents and tests incoming traffic independently of A1.2's sender refactor. A1.2 precedes A1.3, which supplies the shared admission rule with round robin. A1.4 and A1.5 each require A1.3 and can proceed in parallel with each other. Coordinate queue wiring, fixtures and public guidance where edits overlap. Until each sender policy lands, its previous behavior remains possible.

## Outcomes requiring no implementation

Keep whole reads, the existing receive capacity and recovery allowances. Preserve oversized write acceptance and the scheduler interface. There is no new terminal error, receiver reserve, negotiation option or wire change. The earlier [December 12 program](2026-12-12-sctp-architecture.md) is complete and remains separate.

## Binding decisions

Use the [glossary](../../GLOSSARY.md) and the track plan's ADR precedence, preservation conditions, ownership, representation, transitional seams and finite evidence. Each child identifies one implementation context, one intended pull request and one OmniFocus task. Only a verified eligible child can be assigned through `$implement-architecture-slice`. Apply the shared review-loop and contract-closure protocols through the merge receipt, dev-journal completion account and issue and task reconciliation. The plan pin identifies the contract. Each implementation certifies its own head.
