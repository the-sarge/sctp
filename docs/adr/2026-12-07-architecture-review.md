<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# Architecture review outcomes · December 7, 2026

- **Date** 2026-12-07
- **Status** Accepted
- **Evidence pin** [`253ac25`](https://github.com/the-sarge/sctp/tree/253ac25a7fb5282e23348887e30fd3e67da6d4c2) (default branch after [PR #108](https://github.com/the-sarge/sctp/pull/108)). The review read the code at this revision.
- **Implementation baseline** [`794d308`](https://github.com/the-sarge/sctp/tree/794d30844e5d3376ed99df799a3ddebf482624bc) (default branch after [PR #106](https://github.com/the-sarge/sctp/pull/106)). Every line reference below was checked at this revision. Use the cited function names if later changes shift line numbers.
- **Related** [Architecture review outcomes · December 6](2026-12-06-architecture-review.md), [SCTP architecture program · December 6](2026-12-06-sctp-architecture.md), [SCTP architecture program · December 5](2026-12-05-sctp-architecture.md)
- **Implementation** The [SCTP architecture program · December 7](2026-12-07-sctp-architecture.md) packages the accepted items as audited slices.
- **Vocabulary** Domain terms follow [GLOSSARY.md](../../GLOSSARY.md). Architecture terms (module, interface, depth, seam, adapter, leverage, locality, deletion test) follow the shared design vocabulary.

## Context

The December 5 and December 6 programs extracted the association's protocol state into modules with their own interfaces: the outbound and inbound TSN ledgers, the congestion window controller, burst mitigation, the RACK loss detector, the outgoing reset owner, the restart cookie sealer and the DATA packet packer. `Association` in `association.go` is still 5,172 lines. What it holds now is mostly the glue between those modules: who may write, what an inbound packet owes the peer, how settings reach the association, and how tests reach all of it.

This review looked at that glue. It proposed nine deepening candidates. Each was then questioned against the code, the two earlier records and the one known consumer's plan. Four survive as proposed, one survives in a much smaller form, two are deferred until work in flight settles, and two are closed.

Three facts shaped the outcome.

First, the defects fixed since December 6 cluster in two places. Three blocking-write defects ([PR #29](https://github.com/the-sarge/sctp/pull/29), [PR #103](https://github.com/the-sarge/sctp/pull/103), [PR #108](https://github.com/the-sarge/sctp/pull/108)) were each a missed step in a notification protocol that is spread over six functions. [Issue #28](https://github.com/the-sarge/sctp/issues/28) has needed three pull requests so far ([PR #30](https://github.com/the-sarge/sctp/pull/30), PR #106 and the open draft [PR #109](https://github.com/the-sarge/sctp/pull/109)) because the association has no single place that knows what the current inbound packet owes the peer.

Second, the tests reach around the association rather than through it. At the implementation baseline the test files take the association lock by hand 156 times, set the established state directly 37 times and call `gatherOutbound` directly 85 times. No test fixture calls `establish`. The modules extracted so far are tested at their own interfaces, but anything that crosses two of them is tested by seeding association fields.

Third, the consumer depends on the least protected path. The consumer's carrier plan opens one detached data channel per unit of work and relies on backpressure, which pion/webrtc implements by enabling this library's blocking write. Blocking write is therefore the path the consumer exercises on every send, and it is the path with three recent defects.

## Decision

Deepen the four modules below and make the one small prefactor. Defer two candidates until the work they overlap has landed. Close two. Every accepted item preserves wire behaviour and the exported API.

### Outcomes

| Candidate | Outcome | Track | Deciding fact |
| --- | --- | --- | --- |
| Settings resolution | Do | S | Low risk and independent of everything in flight. One build path and one resolved value replace two near-identical merges and three places that fill defaults. |
| Association test driver | Do | T | One real establishment step that fixtures share. It makes every later slice cheaper to characterize. The shared packet and send helper sets proposed with it are closed. |
| Blocking-write gate | Do | W | The consumer's backpressure runs through it. The gate owns the wait loop itself, so a missed notification step can no longer be written at a call site. |
| Inbound packet obligations | Do | H | PR #106 grew the reply accumulator from five fields to sixteen without changing the fact that it exists for only some packets. Its wire-level tests make the deepening safe to do afterwards. |
| DATA transmission stages | Shrink | M | Write once the DATA stage sequence that two gather branches repeat, and share one retransmission commit helper. No new module. The branches stay separate, and the separate clock readings are deliberate and stay. |
| Per-generation association state defined once | Defer | — | Tracks H and S remove a share of the loose state an accepted restart must reset. Judge what is left once they land. |
| Inbound reset responder | Defer | — | PR #106 and PR #109 are rewriting the code it would own. Track H draws the line between replies staged for one packet and reset rules that outlive it. |
| Termination owner | Close | — | No open teardown defect, and the highest concurrency risk of the nine. Track T absorbs its test-side half. |
| Miss-indication detector | Close | — | Review items R3 and R4 of the December 6 record placed the miss-indicator walk in the association. Nothing new argues otherwise. |

### Deepening decisions

Each module is in-process and private to the package. None introduces a Go interface type or a clock port. A module that only decides runs synchronously under the association lock and takes its inputs as values. A module that must block holds a pointer to the association lock, as the retransmission timer already does (`newRTXTimer`).

| Track | Module | Owns after the track | Stays in Association |
| --- | --- | --- | --- |
| S | Settings resolution | The one sequence that turns options into settings (merge, default, validate, pair check) and the resolved value the constructor reads. `Config.applyServer` and `Config.applyClient` (`association.go:616–666`, `730–782`) differ by one statement today; `buildServerConfig` and `buildClientConfig` (`:668`, `:784`) repeat the same pipeline. | Copying resolved settings into association fields, and every decision that reads a setting after construction. The leaf defaults in the retransmission-timeout manager and the receive path stay as they are. |
| T | Association test driver | A goroutine-free establishment step that production and test fixtures share, and one test driver on which every establishing fixture, the base test constructor and the inline establishment sites are built. | Nothing moves out of production code except the split of `initWithOutOfBandTokens` (`:937`) into the step that starts the loops and the step that establishes. |
| W | Blocking-write gate | The blocking-write setting, the blocking-write reservation, the wait loop and every way out of it: admission, a context that ends, validation failure, restart and teardown, with the one rule for when a writer's turn is passed on. Today these are `writePending` and `writeNotify` (`:357–358`) read and written in `sendPayloadData` (`:4160`), `notifyBlockWritable` (`:1346`), `unblockPendingWrites` (`:1356`), `relayBlockWritableLocked` (`:3840`), `pushReleasedOutgoingResetEntriesLocked` (`:3854`) and `popPendingDataChunksToSend` (`:4072`). | Stream validation, admission into the send backlog, and deciding when the backlog has drained. The association tells the gate these facts; the gate decides who wakes. |
| H | Inbound packet obligations | What the inbound packet being processed owes the peer, for every packet: the packet's lifecycle, the one decision to hold a packet obligation until packet completion or release it at once, the verbs through which producers state an obligation, and the storage of the acknowledgement triggers. Today `beginInboundPacket` (`:4349`) creates the accumulator only for a multi-chunk packet on an established association or for any packet in a closing state, so each producer branches on whether it exists, and three trigger fields (`:348–350`) carry the acknowledgement decision beside it. | Each chunk handler's protocol decision and return values, the dispatch in `handleChunk`, the write loop, the closing-reply queue and the lasting reset rules. Wire output is unchanged. |
| M | DATA transmission stages | Nothing new. `gatherOutbound` (`:1832`) runs the same twelve-line DATA stage sequence in its established branch (`:1857–1868`) and in its shutdown-pending and shutdown-received branch (`:1875–1886`); the two copies become one private method, and the two retransmission commit sequences share one helper. | Everything. The stage order, the three clock readings, the burst allowance and each branch's own tail are unchanged. Merging the two branches whole was tried and rejected: it reorders the shutdown drain step. |

### Amendment to the December 6 record

The December 6 record says the default-value layers in configuration, the receive path and the timers stay because direct test constructors rely on them. Track S amends that in one place only. Once every caller of the association constructor passes resolved settings, the constructor's own fallback block (`createAssociationFromConfigWithTsn`, `association.go:823–848`) repeats defaults that resolution has already applied and is removed. The leaf defaults in the retransmission-timeout manager, the receive path and the timers stay.

### Existing work

[PR #109 — Bundle SACK-triggered FORWARD-TSN recovery with control replies](https://github.com/the-sarge/sctp/pull/109) is an open draft for issue #28, based on the implementation baseline. It was evaluated as existing work against the same gates as the slices of this program, at head `02bb5a7`, by two independent reviews. The audit record is attached to the pull request that published this record. Both reviews found that it keeps the reply accumulator reachable after packet completion and gives one reply two places that finish it, which is the shape track H removes. The defect it addresses is one extra control packet of 24 to 28 bytes, with no effect on data or interoperability.

It is not a baseline for any track, and no slice waits on it. The recommended disposition is to hold it as a draft and rebuild its behaviour after track H's second slice, as the first new packet obligation on the owner. That disposition is the operator's decision; this record does not make it. The pull request has continued to change since the audit, and no later head was evaluated.

### Deferred

| Candidate | Why it waits | Re-evaluate when | Shape if it survives |
| --- | --- | --- | --- |
| Per-generation association state defined once | `restartAssociation` (`association.go:2296`) resets state field by field, and the constructor initializes the same fields separately. Track H moves the per-packet acknowledgement state behind its owner, and track S gives the constructor one resolved value to read. Both shrink the list. | Tracks H and S have merged. | One function that both the constructor and an accepted restart call. Do not swap a whole state value: the association lock, the stream registry and the timers outlive a generation. |
| Inbound reset responder | `handleReconfigParam` (`:3887`), `resetStreamsIfAny` (`:3951`) and the retry in `handlePeerLastTSNAndAcknowledgement` (`:2806`) mix two things: replies staged for the current packet and reset rules that persist until a later acknowledgement. PR #106 rewrote the first and PR #109 touches the second. | Track H has merged and issue #28 is closed. | The lasting half only: which deferred inbound resets exist and when each completes. The staged half belongs to track H's owner. |

Both candidates have since been re-evaluated once their triggers were met. Per-generation association state defined once became track P, the [generation state plan](2026-12-07-generation-state.md), and merged in PR #147. The inbound reset responder was re-evaluated at `4d5a223`, after PR #142 closed issue #28, and is closed without code; it is listed under [Outcomes closed without code](#outcomes-closed-without-code) with its revisit triggers, and the evaluation is in [the program tracker](https://github.com/the-sarge/sctp/issues/111#issuecomment-7507015424).

### Observation outside this program

`handleChunk` (`association.go:4421`) checks a packet's verification tag only once an accepted restart has occurred (`a.restartGeneration != 0`). Before the first restart, tag checks are left to the individual chunk handlers. This is not a deepening candidate and no track changes it. It should be triaged as its own issue. Triaged and fixed in [Check the verification tag before the first restart in one place (issue #140)](https://github.com/the-sarge/sctp/issues/140): `handleChunk` now checks every packet regardless of restart history.

## Sequence

| Order | Work | Why here |
| --- | --- | --- |
| First | The first slices of tracks S, T and W | None has a blocking slice and none edits production code that PR #109 changes. Track T's first slice makes the characterization tests of later work cheap. Track W's first slice is test-only and is the preservation evidence for the consumer's path. |
| Next | The remaining slices of tracks S, T and W | Each waits only on its own track's first slice. Track W's second slice introduces the gate. |
| Once the disposition of PR #109 is decided | Track M, and track H in order | Both are written against the implementation baseline and edit code PR #109 rewrites. Each stops for a fresh audit if PR #109 merges first. |
| After track H's second slice | The remaining scope of issue #28 | It becomes one change to the owner's policy, or one new obligation on the owner. |
| After tracks H and S | Re-evaluate per-generation association state defined once | Both tracks shrink the list of state an accepted restart resets. |
| After track H and the closure of issue #28 | Re-evaluate the inbound reset responder | Track H settles which half of the reset handling is staged for one packet, and issue #28 is still changing the other half. |

The program index carries the slice-level edges. No slice waits on a slice of another track. File overlap alone is not a dependency.

## Outcomes closed without code

| Do not do this | Why | Revisit if |
| --- | --- | --- |
| Give teardown one owner that performs a single terminal transition for `close`, the read loop's exit, the write loop's exit and the failure paths | The four paths run in different goroutines under different lock states, and making them one transition is the highest concurrency risk among the nine candidates. No teardown defect is open. The friction it would remove from tests (closing timers and the write loop by hand) is removed by track T's fixture instead. | A teardown defect is found, or a teardown path gains a fifth caller. |
| Extract a miss-indication detector from SACK processing | Review items R3 and R4 of the December 6 record keep the miss-indicator walk, fast-retransmit selection and Fast Recovery entry in the association, between the outbound TSN ledger and the congestion window controller. The walk reads and writes both, so a detector would take both as parameters and hide no decision. | none: rejected on merit |
| Invoke stream callbacks only after the association has finished reacting to the event that caused them | The unlock for the buffered-amount callback is fixed by the public callback contract and by review item R3. Defects around it were fixed at their sites (B9). Moving it is a compatibility decision, not a deepening. | The public callback contract is reworked for another reason. |
| Make the send backlog the single entry point for writes, reset markers and released parked entries, and have it wake blocking writers | It reopens an outcome the December 6 record closed: legal empty writes bypass the backlog and the reset marker stays on the stream-scheduler path. It also moves decisions of the outbound stream identity plan that tests pin. Track W's gate sits beside the backlog and is told about admission and draining by the association. | A new admission rule has to be added to all three paths. |
| Give tests one shared set of helpers that build a peer packet, feed it and decode the replies, and another that sends DATA, delivers a SACK and marks a retransmission | The audit of track T found that two of the three helpers taken for inbound are outbound, and that neither set removes a state the real path cannot reach. The one inbound helper that used the association's own header is corrected inside track T. | Track H starts a wire-level test migration, a later track is about to write a fourth copy of one of these operations, or two copies are found to differ in send-time or RACK-insert behaviour. |
| Have the gather only decide and move all serialization to one place | The DATA packet packer already owns placement, and control packets are marshalled where they are gathered so a failure can be logged against its cause. Track M removes the duplication this candidate pointed at. | A second packing strategy is needed. |
| Extract the inbound reset responder: the requests waiting on the peer's cumulative TSN and the last completed request, behind one owner. Closed on re-evaluation at `4d5a223`. | Track H gave the replies staged for one packet their owner, the inbound packet owner. What lasts is three fields, `reconfigRequests`, `completedPeerRSN` and `hasCompletedPeerRSN`, each with one admission site (`handleReconfigParam`), one completion site (`applyInboundReset`), one retry site (`handlePeerLastTSNAndAcknowledgement`) and one reset on restart (`beginGeneration`). The rule that joins the two halves, In Progress while the request's sender's last TSN is ahead of the peer's cumulative TSN, needs both the inbound TSN ledger and the packet owner, so it stays in `resetStreamsIfAny` either way. An owner for the three fields would expose admission, lookup, count, eligible iteration, completion and the replay check: an interface as wide as what it hides. | The association answers a second kind of RFC 6525 request, so several request types share pending and completed state; deferred requests gain a rule of their own, such as completion in RSN order or expiry; or a defect shows a deferred reset completing outside the retry site. |

The outcomes closed by the December 5 and December 6 records stand, apart from the one amendment above.

## Consequences

Every accepted item is a deepening and should preserve behaviour. Each slice shows preservation evidence that passes on its base and stays green: characterization tests written first where its plan specifies them, and otherwise the existing tests or an earlier slice's merged tests that its plan names. Where an existing test seeds state the real path cannot reach, replace it with a test at the new interface rather than keeping both.

- **Track S:** no exported declaration and no option method changes. The constructor stops accepting a raw `Config`.
- **Track T:** test files change widely, in three batches that each stay green. One production function is split. Test bodies the track does not edit may still write fields that establishment owns.
- **Track W:** the blocking-write notification protocol has one owner. Association-level tests observe it only through `Stream.Write`, and the turn-passing rule is tested at the gate's own interface.
- **Track H:** every inbound packet opens the owner, so the producers lose their existence branches, and the per-packet fields leave `Association` and the restart reset list. PR #106's wire-level tests and a table of publication points are the preservation evidence.
- **Track M:** `gatherOutbound` loses one copy of the DATA stage sequence and one copy of the retransmission commit.
