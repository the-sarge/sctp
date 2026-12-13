<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# Negotiated recovery test setup implementation plan

**Date** 2026-12-12 · **Status** Accepted for implementation · **Track** 2 of 3, RT in the [December 12 SCTP program](2026-12-12-sctp-architecture.md) · **Depends on** None.

**Normative scope** The current decision, RT1 contract, acceptance and preservation evidence, blockers and stops below. **Audit history** None for this new slice. **Related decisions** [Association test driver T1–T3](2026-12-07-association-test-driver.md), [stream limits L1](2026-12-05-stream-limits.md) and [inbound packet obligations H](2026-12-07-inbound-packet-obligations.md).

## Goal

Recovery scenarios should exercise the negotiated mode they ask for. Use the existing test peer and the production establishment calculation, with a precondition that fails before any recovery action if the requested mode was unavailable.

## Current shape

Verified 2026-12-12 at the [source baseline](https://github.com/the-sarge/sctp/tree/c16605b0408ca4716889e1bee8526bcb3675e1d5). Use the named functions if line numbers move.

- `association_driver_test.go:22–72,76–130,145–182` supplies independent peer extension bits, pins local tag and initial TSN before construction and passes both INITs to `establishFromInits`. The production calculation at `association.go:978–989,2082–2150` distinguishes I-DATA from I-FORWARD-TSN.
- `association_inbound_admission_test.go:17,324–335` offers two peer outbound streams, the requested inbound count and optional I-DATA, with no forward extension. It sets immediate acknowledgements. Of 108 calls to this helper, 38 locations subsequently enable forward recovery. These are source locations, not counts of table rows.
- In `sender_recovery_test.go`, 32 callers use `prepareSenderRecovery` at lines 17–26. The custom sender at 478–488 and receiving peer at 651–656 adjust flags separately. The four other locations are `association_control_reply_test.go:250–252`, `association_inbound_admission_test.go:302–307`, `closing_replies_test.go:359–364` and `inbound_packet_test.go:629–632`. The earlier driver migration intentionally excluded later test-body setup. This is a scoped follow-up to that exclusion.

## Decision

**Owner's design, adopted.** Use an explicit opt-in recovery setup beside the existing admission helper. Let both pass inputs to the same test driver. Preserve the default peer, signature and behavior for the 70 other calls. The opted-in path supplies local interleaving through the usual settings and declares the peer's actual extensions before construction. Assert the result immediately. Keep the requested mode independent of the production calculation being checked.

| Scenario | Peer offers | Expected interleaving / classic forward / interleaved forward |
| --- | --- | --- |
| Classic recovery | FORWARD-TSN without I-DATA | false / true / false |
| Interleaved recovery | I-DATA and I-FORWARD-TSN | true / false / true |
| Ordinary admission with I-DATA | I-DATA alone | true / false / false |
| Ordinary admission without extensions | Neither | false / false / false |

Use local interleaving support for both I-DATA rows. Pin local TSN 100 where the setup currently resets the sender to 100. Retain the deliberately sent chunk at 100 and the abandoned chunk at 101 and the custom ranges where applicable. The second endpoint in `TestSenderRecoveryHeartbeatDeadline` must accept the sender's actual packet. Pin its local tag from the sender's peer tag and describe the sender's tag and initial TSN in its peer input. The default symmetric ports already match. Verify the receiving endpoint advances its received cumulative TSN to 101. Avoid rewriting established ports or tags.

Preserve two inbound streams where stream 2 is intentionally invalid. Keep the existing send counts except for synthetic senders assigning through stream 20 or 8 at `sender_recovery_test.go:484–488,758–763,878–883`. Give those senders at least 21 or 9 outbound streams respectively without changing inbound admission. Leave synthetic sent chunks, gap state, later receive-credit changes, explicit ACK mode overrides, callbacks, restart and close actions in their cases. Keep the test clock, RTO pins, 199/200 ms wakeup observation, writer drains, and the deliberately tiny 24/28 byte packet limits at `451–453,847–849`. Those limits exercise control space below the normal MTU validation at `association.go:94–114`. Do not move them to public settings.

**Do not do this.** Enabling recovery by default hides the negative cases. Assigning the result in a wrapper still bypasses negotiation. Adding a second driver or a wire handshake to each case adds runtime and ordering obligations without testing another recovery decision. **Revisit if** `none: rejected on merit` for each.

**Non-goals.** No production changes, new connection adapter, scheduled timing changes, general rewrite of synthetic handlers, correction of unrelated direct field writes, or coverage claim about the ordinary in-band handshake.

## Slice graph

| Slice | Disposition | Delivery | Blocked by | Temporary seam to remove |
| --- | --- | --- | --- | --- |
| RT1 | New | Establish the intended peer mode before the 38 selected test setups exercise recovery | None | None |

## Implementation slices

### Slice RT1 — Negotiate recovery modes in the test driver

**Delivery and existing work.** New, test-only slice. Retain the merged driver and sender scenarios. The earlier [sender draft (PR #109)](https://github.com/the-sarge/sctp/pull/109) is closed and superseded by [packet completion (PR #142)](https://github.com/the-sarge/sctp/pull/142). Reuse no draft implementation or test harness. No unresolved branch or partial migration in this scope. **Blocked by** None.

**Single owner and authority.** The test peer supplies facts, the existing production establishment step alone derives the negotiated mode, and the test scenario owns the subsequent ledger and timing stimulus. No new persisted fact, restart path or production consumer. **Transitional seams** None. The two setup choices model different offers and introduce no duplicate negotiation rule.

**Blast radius and artifacts.** All changes are verification aids in the named Go tests. Plans and tracking are process metadata. No shipped behavior, safety enforcement or blocking maintained aid. The only added obligation is declaring the intended offer and verifying it before use. Keep fixtures inside their current test and synctest lifetimes with the existing cleanup. No shared defaults, external interfaces, state persistence, runtime costs, security behavior, locks, dependencies, or network traffic change. No untraced effect accepted.

**Representation and closure.** Universal structural guarantee over the 38 enumerated setup locations using typed `testPeer` and `testAssociationSetup` inputs. The production mode calculation owns their meaning. Behavioral evidence is example-level for the four rows and existing scenarios. Closure not triggered. These test inputs carry no runtime authority and the focused table distinguishes the negotiated modes. No recursive harness verification.

**TDD and evidence budget.** Before replacing the first setup, assert the requested negotiated mode immediately after the old helper and before any assignment in the exact-fit scenario. It fails for both positive modes. Use a single four-row table for the two positive and two negative offers above, then migrate the identified callers. Keep the table independent of the helper's internal calculations. The table sees selection, while the existing 40/44 byte exact fits, mixed ordering, heartbeat deadline receiver, restart and callback tests see wire output and timing. Neither observes a live opening. Review the diff against the 34 plus four locations and unchanged default path. Finish with those checks and normal certification. No analyzer, mutations, additional platforms, repetitions or timing trials. One fresh review and at most one ordinary replacement.

**Dispatch context and slice audit.** One fresh context receives RT1, the driver decision at lines 75–81 and 109–111, the named driver and admission helpers, the setup sites and representative packet and timing assertions. No unresolved history or governing diff. The shared preparation helper covers 32 sites. The rest are six explicit adjustments. **Do not do this.** A helper-only first change has no independent behavioral witness. Splitting the four neighboring cases duplicates the same setup review and leaves one small, identical migration open. Combining FP1 would change the subject and its evidence together. **Revisit if** `none: rejected on merit` for each. The existing SNAP calculation already supports these offers. HS1 and FP1 provide no prerequisite.

**Approach stops.** Stop if the driver cannot represent the needed modes without changing production settings or the intended recovery outcomes, a new adapter or timing model is required, or the default and opt-in cases cannot remain independent.

## Acceptance criteria

- [ ] The 38 selected setups negotiate forward support before exercising recovery, with no post-establishment override of the negotiated mode or receiving peer identity in those setups.
- [ ] Both default rows remain free of recovery support, and the 70 unrelated callers retain their setup behavior.
- [ ] Existing packet, stream admission, callback, restart and deadline checks remain meaningful with only the intended test input changes.

## Validation gates

Run `go test -race -run '^Test(RecoveryPeerModes|SenderRecovery.*|DeferredResetRespondsOnForward|AssociationStaleForwardTSNAcknowledgement|ClosingForwardAfterStagedData|InboundPacketAckPublication)$' .`, naming the new table `TestRecoveryPeerModes`. Inspect the four negative and positive outcomes together and confirm only test files changed. `task preflight` supplies the full suite, race and repository gates. Require `ci-required` on that head.

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern this slice. There are no `Review-loop exception:` entries in `AGENTS.md`. Apply the shared design-cost reference in any permitted re-audit. The protocols govern representation and artifact gates, finite evidence and review budgets, semantic families, approach stops across review and verification, diagnosis before reruns, local certification of the pushed head and base, hosted CI on that head, merge, the dev-journal completion account and pointer-based tracking. Keep the contract here and the live issue and task state in the tracker and OmniFocus.
