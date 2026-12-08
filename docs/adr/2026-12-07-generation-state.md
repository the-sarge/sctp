<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# Generation state

**Date** 2026-12-07. **Status** Accepted for implementation. **Track** P in the [SCTP architecture program · December 7](2026-12-07-sctp-architecture.md). **Depends on** Tracks H and S, both merged; no open slice. **Normative scope** The one slice below governs where the association's generation state is initialized for the first generation and for each accepted restart. It implements the deferred candidate "Per-generation association state defined once" from the [December 7 architecture review](2026-12-07-architecture-review.md#deferred). **Audit history** Re-evaluation of the deferred candidate at `626f52d` in [the program tracker (issue #111)](https://github.com/the-sarge/sctp/issues/111#issuecomment-7505125468). Independent slice audit on 2026-12-07 at `626f52d`: pass with required changes, applied in this revision; the slice is unchanged. Its report is in the docs PR that publishes this plan.

## Goal

Write the association's generation state in one place. After this track a single private method initializes every field of the generation state from a local tag, an initial TSN and an empty pending queue. The constructor calls it for the first generation, and `restartAssociation` calls it for each accepted restart. A field added to the generation state is then written once and reaches both paths. Today it must be added to the constructor literal and to the restart's reset list separately, or only to the restart when its zero value is the fresh value. The interface is one method with three parameters. Wire behaviour, timers, locking, exported identifiers and the restart's ordering guarantees stay as they are.

## Current shape

Verified at `626f52d`. Line references are at that revision. The probes named below ran in scratch copies of the tree; none is part of the repository.

**Two writers of one list.** `newAssociationFromSettingsWithTSN` (`association.go:816–883`) initializes generation state in its struct literal: `outboundTSNLedger`, `pendingQueue`, `controlQueue`, `myVerificationTag` (a fresh `generateInitiateTag()`), `initialTSN`, `minTSN2MeasureRTT`, `outgoingResets` and `reconfigRequests` (`:833–845`). It also stores a zero `srtt` (`:872`), builds the RTO manager and the RACK detector (`:842`, `:860`), and leaves the rest of the list at their zero values. `restartAssociation` (`:2237–2304`) resets the same state field by field. It closes the old generation's closing replies and inbound packet obligations (`:2251–2252`). After the stream loop and `writeGate.writesInvalidated()` (`:2253–2265`) it rebuilds or resets the TSN ledgers, queues, outgoing resets, reconfiguration requests, completed peer RSN and dormant inbound streams, sets the tag, initial TSN and RTT measurement TSN, clears the `willSend*`, `willRetransmitFast` and `shutdownCompletePending` flags and `ackState` (`:2266–2283`), and, after `setPeerInit`, resets the RTO manager, SRTT, RACK detector and burst mitigation (`:2285–2292`). Then it calls `establish` (`:2294`).

**The pattern has repeated.** Changes that added or changed generation state edited both writers or only the restart:

- `a0b45d8` moved the ssthresh initialization out of the restart and into `setPeerInit`.
- `3f6f80a` added `rackCompletedRecoveries` to both the constructor and the restart's RACK reset.
- `0d9b4ff` added the reset-suspension clear to the restart.
- `0890c05` changed the inbound ledger construction expression in both.
- `794d308` ([Publish shutdown and closing restart replies at packet completion (PR #106)](https://github.com/the-sarge/sctp/pull/106)) added the `closingReplies` and `shutdownAfterInput` resets to the restart.

None of these shipped a missed reset; each relied on its author remembering the second place. [Bundle SACK-triggered FORWARD-TSN recovery with control replies (PR #109)](https://github.com/the-sarge/sctp/pull/109), an open draft, adds two more restart resets at head `bc2b6ab` (`clearDeferredForward`, `hasWriterReplies`).

**What has already moved behind owners.** Track H made `inboundPacket.restart` (`inbound_packet.go:101–107`) the one reset of the per-packet acknowledgement and shutdown triggers. Earlier tracks gave the RTO manager, RACK detector, both ledgers, the outgoing reset owner and the dormant inbound streams their own reset or discard methods (`rtx_timer.go:179`, `rack_detector.go:121`, `outbound_tsn_ledger.go:56`, `inbound_tsn_ledger.go:70`, `outgoing_reset.go:297`, `dormant_inbound_streams.go:59`). Track S gave the constructor one resolved settings value. The duplication that remains is the list of these calls and of the fields with no owner, not their bodies.

**The peer's half is already shared.** Every establishment path, including the restart, takes the peer's half of a generation from `setPeerInit` (`association.go:933–948`) and `establish` (`:977–996`). That covers the peer verification tag, the inbound ledger's cumulative TSN, the peer's receive credit, the congestion window, the peer's extensions, stream counts, stored INIT and COOKIE ECHO, and `myCookie` when a responder cookie is set. `inboundTSNLedger.reset` clears every per-generation field of that ledger. The rest are its TSN horizon and SACK entry capacity, which derive from settings that never change. The restart's reconstruction of the inbound ledger (`:2266`) is therefore unobservable: deleting it fails no test.

**What outlives a generation.** These are not reset by the restart, and some must not be:

- the lock
- the connection and its close state
- the stream registry, which `Stream.restartTo` adjusts per stream
- the timers: `t3RTX` holds a pointer to the RTO manager (`:877`), and `writeGate` holds the lock (`:880`)
- the channels, `handshakeCompleted` and the abort state
- the settings-derived values
- the ports
- the stats and byte counters
- the restart cookie keys
- `restartGeneration` itself

The census of the `Association` fields at `626f52d` (`:232–357`), each assigned to one group:

| Group | Fields | Written by |
| --- | --- | --- |
| Generation state | `myVerificationTag`, `initialTSN`, `minTSN2MeasureRTT`, `outboundTSNLedger`, `outgoingResets`, `pendingQueue`, `controlQueue`, `reconfigRequests`, `completedPeerRSN`, `hasCompletedPeerRSN`, `dormantInbound`, `inbound`, `closingReplies`, `willSendForwardTSN`, `willRetransmitFast`, `willSendShutdown`, `willSendShutdownAck`, `willSendShutdownComplete`, `shutdownCompletePending`, `ackState`, `rtoMgr` (its estimates), `srtt`, `rackDetector` (its dynamic state), `burstMitigation` | today the constructor and the restart; after P1 `beginGeneration` |
| Peer's half | `peerVerificationTag`, `inboundTSNLedger` (its contents), `rwnd`, `congestionWindow` (its state), `peerForwardTSN`, `peerInterleaving`, `peerIForwardTSN`, `sendZeroChecksum`, `useForwardTSN`, `useIForwardTSN`, `useInterleaving`, `maxPayloadSize`, `myMaxNumOutboundStreams`, `myMaxNumInboundStreams`, `storedInit`, `storedCookieEcho`, `activeStreamCounts`, `responderStreams` | `setPeerInit`, `establish` and the handshake handlers, unchanged |
| Lifecycle | `state` | the handshake, `establish`, shutdown and close paths, unchanged |
| Restart and handshake | `myCookie` (the echoed restart cookie, or the responder cookie `establish` adopts at `:989`), `restartGeneration` | `restartAssociation`, `handleInit` and `establish`, unchanged |
| Outlives a generation | `bytesReceived`, `bytesSent`, `lock`, `netConn`, `netConnCloseOnce`, `netConnCloseErr`, `willSendAbort`, `willSendAbortCause`, `abortSentOnce`, `abortSentCh`, `sourcePort`, `destinationPort`, `restartCookies`, `mtu`, `localInterleaving`, `recvZeroChecksum`, `maxReceiveBufferSize`, `maxMessageSize`, `maxReassemblyQueueEntries`, `fastRtxWnd`, the timers `t1Init`, `t1Cookie`, `t2Shutdown`, `t3RTX`, `tReconfig` and `ackTimer`, `timerMu`, `timerUpdateCh`, `rackDeadline`, `ptoDeadline`, `timersClosed`, `streams`, the channels `acceptCh`, `readLoopCloseCh`, `awakeWriteLoopCh`, `closeWriteLoopCh` and `handshakeCompletedCh`, `handshakeCompleted`, `closeWriteLoopOnce`, `silentError`, `ackMode`, `stats`, `writeGate`, `name`, `log` | the constructor; abort, close and timer stops in their own paths |

`myMaxNumOutboundStreams` and `myMaxNumInboundStreams` carry the previous generation's negotiated counts into the restart's negotiation (`:2229`, `:2294`), so stream counts can only shrink across restarts. That is today's behaviour and stays so: they are not generation state and do not join the method. `willSendAbort` is terminal. `handleCookieEcho` refuses every COOKIE ECHO while it or `shutdownCompletePending` is set (`:2465–2467`), so no restart begins with either set. The RACK and PTO deadlines are cleared by the restart's timer stops (`:2244–2249`), which stay restart-only.

**What pins the restart's resets.** Deleting each reset statement from `restartAssociation` and running the package suite, the following fail:

- the inbound packet reset: `TestInboundPacketAckPublication`, `TestInboundPacketPublicationPoints`
- the outbound ledger: `TestAssociationOutgoingResetSuspendsIdentifier`
- the pending queue: that test, `TestAssociationPeerRestartEndToEnd` and `TestDirectionalStreamLimitsOutbound`
- the outgoing reset owner: `TestAssociationOutgoingResetSuspendsIdentifier`
- the dormant inbound streams: `TestAssociationPeerRestartEndToEnd`
- the verification tag: four tests, including `TestAssociationRestartCookieEcho`
- the RTO manager: `TestAcceptedRestartKeepsCreationRTOInitial`
- burst mitigation: `TestAssociationPeerRestartEndToEnd`

These are eight of the restart's twenty-two reset statements. Deleting any of the other fourteen fails nothing: closing replies, the inbound ledger reconstruction, the control queue, the reconfiguration requests, the two completed peer RSN statements, the initial TSN, the RTT measurement TSN, the three statements that clear the six flags, `ackState`, SRTT and the RACK detector. A characterization test probe, `TestAcceptedRestartBeginsFreshGenerationState` (defined under P1), passed at `626f52d`. It failed for every one of those fourteen deletions except the inbound ledger reconstruction, whose effect `setPeerInit` overwrites, and for each of the eight already pinned. On a prototype of P1 it fails when any one statement of the method is deleted.

## Decision

1. **One method writes the generation state.** A private `Association` method (suggested name `beginGeneration(tag, tsn uint32, pending *pendingQueue)`) sets every field in the generation-state row of the census. It does so in the forms below, which reproduce today's values exactly.

   | Field | Form |
   | --- | --- |
   | `myVerificationTag`, `initialTSN`, `minTSN2MeasureRTT` | `tag`, `tsn`, `tsn` |
   | `outboundTSNLedger`, `outgoingResets` | constructed from `tsn` (`newOutboundTSNLedger`, `newOutgoingResetOwner`) |
   | `pendingQueue` | the `pending` argument |
   | `controlQueue`, `reconfigRequests` | constructed empty |
   | `completedPeerRSN`, `hasCompletedPeerRSN`, the six flags, `ackState`, `closingReplies`, `burstMitigation` | zero values (`ackStateIdle` is the zero value) |
   | `dormantInbound`, `inbound` | their owners' `discard` and `restart`, in place |
   | `rtoMgr`, `rackDetector` | their owners' `reset`, in place: `t3RTX` holds the RTO manager, and the RACK detector carries configured policy |
   | `srtt` | `Store(float64(0))`, since other goroutines read it lock-free |

   The method takes no settings and reads no peer state. Its doc comment names the census groups so that a reader adding a field knows which row it joins. It also records one borrowed invariant: `inboundPacket.restart` has open-packet semantics (`inbound_packet.go:101–107`), and the constructor calls the method with no packet open, so there it only returns the zero value.
2. **The constructor and the restart call it, once each.** The constructor drops the eight generation-state entries from its literal and the separate `srtt` store. Right after it builds the RACK detector, and before it starts the timer goroutine, it calls the method with `generateInitiateTag()`, the initial TSN and `newPendingQueue(settings.interleaving.newStreamScheduler)`. Since #146 the constructor receives the tag as a parameter: SNAP passes its local token's initiate tag, and every other caller still passes `generateInitiateTag()`. `restartAssociation` keeps, in order: its fallible pending-queue validation, the timer stops, the generation increment, the stream loop and `writeGate.writesInvalidated()`. It then calls the method with the candidate's tag and TSN and the validated queue, sets `myCookie`, calls `setPeerInit` and `establish`, and runs the low-water callbacks after unlocking, as today. No restart-only transition moves into the method.
3. **The restart stays atomic on failure.** The only fallible step, `pendingQueue.setInterleaving` on a fresh queue (`pending_queue.go:405`), which can fail with a nil stream scheduler, stays before the first mutation. The method cannot fail. This is why the queue is a parameter.
4. **The inbound TSN ledger is built once, by the constructor.** It is a lasting owner whose contents form the peer's half: `setPeerInit` resets them on every establishment path. The restart's reconstruction is deleted, and no other line replaces it. Its TSN horizon and SACK entry capacity derive from `maxReceiveBufferSize` and `mtu`, which no production code writes after construction. Some tests assign them directly (for example `closing_replies_test.go:32`), and none fails with the deletion. After P1, `newInboundTSNLedger(` has one non-test call site.
5. **Two groups of restart statements move, unobservably under the lock.** The closing-reply and inbound-packet resets move from before the stream loop to after `writeGate.writesInvalidated()`. The RTO, SRTT, RACK and burst resets move from after `setPeerInit` to before it. Neither `Stream.restartTo` (`stream.go:655–687`) nor `writesInvalidated` (`blocking_write_gate.go:119–126`) reads a moved field, and `setPeerInit` reads none of the four. Everything runs under the association lock with no unlock between them, and timer callbacks and woken writers need that lock. Three getters read without it: `SRTT()`, `CWND()` and `RWND()` (`association.go:1964–1979`; `congestion_window.go:9–11`), and `setPeerInit` writes the window and the receive credit. Moving the SRTT store ahead of `setPeerInit` changes the order of these independent atomic stores, so a concurrent caller could now see SRTT zero next to the previous generation's window. No API promises a consistent snapshot across these getters, so this change is accepted and is not a promise.

**Owner's design.** n/a. This is not a contained design: the method is an extraction inside the state owner, `Association`, under its lock, and it adds no mechanism.

**Rejected alternatives (do not do this).**

- **Swap a whole association state value.** The lock, the stream registry, the timers and the channels outlive a generation, and other modules hold pointers into the association (`t3RTX.rtoMgr`, `writeGate`'s lock). *Revisit if:* none: rejected on merit.
- **Group the generation state into an embedded struct reset by one assignment.** New zero-valued fields would then reset automatically. But four of the fields must be reset in place: the RTO manager is shared with `t3RTX`; the RACK detector carries policy; the inbound packet's restart has open-packet semantics; and SRTT is read lock-free, so a whole-struct write would race. The grouping would therefore be split between a struct and a method anyway. The two test composite literals that set these fields directly (`association_test.go:5003`, `stream_test.go:559`) would stop compiling, because Go does not allow promoted fields in composite literals. *Revisit if:* after P1, a generation-state field is found missing from the method because its author did not add it.
- **Reset the value owners in place instead of constructing them.** `outgoingResetOwner.reset` on a zero value leaves its maps nil, and a later request would panic. Keeping construction in the literal and resetting in the method would write the initial TSN twice. Their `reset` methods stay for their test callers. *Revisit if:* none: rejected on merit.
- **Move the timer stops, the stream loop or the write-gate invalidation into the method.** These are transitions out of a live generation, not initial state, and the constructor has nothing to stop. *Revisit if:* none: rejected on merit.
- **Let the method build the pending queue itself.** The restart would then validate one queue and install another, or validate after it had started mutating. *Revisit if:* `setInterleaving` on an empty queue becomes infallible.
- **A reflective census test that fails when an `Association` field is unclassified.** It would be a maintained verification aid with its own upkeep, and the census in this plan plus one characterization test meets the review's outcome. *Revisit if:* the revisit trigger of the embedded-struct alternative fires.

**Non-goals.**

- Any change to wire output, timer behaviour, locking or exported identifiers.
- The peer's half (`setPeerInit`, `establish`).
- The stream restart (`Stream.restartTo`).
- The verification-tag check before the first restart, the review record's [observation outside this program](2026-12-07-architecture-review.md#observation-outside-this-program).
- The inbound reset responder, since closed without code (see the review record).
- The behaviour of PR #109 and of its rework.
- Removing or rewriting the owners' `reset` methods, which tests call.
- Rewriting existing tests.
- The out-of-band (SNAP) path's verification tag: `establishFromInits` keeps the constructor's random tag rather than the local INIT's `initiateTag` (`association.go:502`, `:920–931`). P1 keeps that as it is; it needs checking outside this program. Resolved after P1 by [SNAP association keeps a random local verification tag (issue #146)](https://github.com/the-sarge/sctp/issues/146): `createSNAPAssociation` passes the local token's initiate tag to the constructor, which hands it to `beginGeneration` with the token's initial TSN, so `beginGeneration` stays the only writer of the tag.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam removed |
| --- | --- | --- | --- | --- |
| P1 | New | The generation state written by one method that the constructor and an accepted restart both call; the restart's redundant inbound ledger reconstruction removed | None | The second list of generation state |

P1 is on the frontier. No slice of this or any other track blocks it or waits on it. PR #109 and its successors edit `restartAssociation` too. File overlap alone is not a dependency: rebase and rerun the gates on the combined base before merge.

## Implementation slices

### P1 — Write the generation state once

**Delivery and single owner.**

1. First commit: `TestAcceptedRestartBeginsFreshGenerationState` in `association_restart_cookie_test.go`, unchanged from the TDD section below. It passes on the base and stays green.
2. Add the method (decision 1).
3. Call it from the constructor and from `restartAssociation`, deleting the statements it replaces and the inbound ledger reconstruction (decisions 2–5).

After the slice the generation state has one initializer, and the constructor and the restart set none of its fields themselves. No fact changes mutation owner: `Association` remains the only writer, under its lock.

**Existing work, blockers and temporary seams.** New slice, no blockers. Tracks H and S, the triggers of the deferred candidate, have merged.

PR #109 at `bc2b6ab` is an open draft. The program index recommends rework and split, and its disposition is the operator's. P1 is not built on it and does not wait for it. If a change that adds generation state merges before P1 is dispatched, the new fields join the method, and the characterization test seeds and checks them inside this slice's budget, as long as each is reset in one of the decision 1 forms. Otherwise stop (see Stop conditions). If P1 merges first, such a change adds its resets to the method rather than to `restartAssociation`. For PR #109 at `bc2b6ab` this is already decided. Its `deferredForward` (zero value) and `hasWriterReplies` (false) are generation state and join the method. `clearDeferredForward` also clears `forwardDeadline` under `timerMu` and wakes the timer loop (`sender_recovery.go:176–182` at that head); that part is a timer stop and stays with the restart's timer stops. `immediateForwardTarget`, which it adds without a restart reset because `willSendForwardTSN` gates it, is generation state too and joins the method as a zero value.

P1 introduces no adapter, duplicate representation or transitional seam, and retains none.

**Authority, representation and blast radius.** All state is in memory and confined to the association lock, apart from the lock-free reads of SRTT, the congestion window and the receive credit. Nothing is persisted or parsed.

- **Obligations removed:** keeping two lists of generation state in step.
- **Obligations added:** none. The method's comment records the census grouping that already holds.
- **Ordering:** in the restart, the moved statements (decision 5) are unobservable under the lock. Only the order of the SRTT store relative to the window and receive-credit stores changes for the three lock-free getters, which promise no snapshot across one another. In the constructor, the fields are set after the literal instead of in it, but before the timer goroutine starts and before the association is returned. `generateInitiateTag` is still the constructor's only call into the random generator after the initial TSN. Since #146 a SNAP association takes its tag from the local token and makes no such call.
- **Values:** both ledgers and the outgoing reset owner become freshly constructed values on restart, where today they are reset in place. The results are equal: the census probe compares them with `newOutboundTSNLedger(tsn)` and `newOutgoingResetOwner(tsn)`. Nothing holds their addresses (verified by search for `&a.outboundTSNLedger` and `&a.outgoingResets`).
- **Interfaces, wire format, timers, failure handling and dependencies:** unchanged. A failed scheduler validation still returns before any mutation.
- **Performance:** one more call per construction and per restart. Not measured, not a criterion.
- **Untraced:** none.

**Artifact classification.**

- **Shipped behavior, preserved:** the method, its two call sites and the deleted reconstruction.
- **Borrowed-invariant record kept with the code:** the method's doc comment.
- **Verification aid:** the characterization test.
- **Traceability metadata:** this plan and the glossary entry.
- No maintained harness.

**Contract closure.** Not triggered. The slice preserves behaviour and creates no new path or state. Its two paths are the two callers of one method. The regression it guards against, a generation-state field left stale by the restart, is caught statement by statement by one focused test: thirteen of the restart's reset statements by the new test alone and eight by both it and the existing tests named under Current shape. The twenty-second, the deleted inbound ledger reconstruction, is unobservable. An extraction with two callers does not trigger closure by itself.

**Representation contract.** The census is a universal claim over the `Association` struct's field declarations at the dispatch base. Its owner is this plan's census table, checked against the struct at the dispatch base; the method's doc comment is a record of it. The guarantee is universal by inspection: the implementer compares the struct with the census before the first edit. Evidence that each generation-state field is reset on restart is example-level, through one test row.

**TDD and evidence budget.** `TestAcceptedRestartBeginsFreshGenerationState` uses the restart test helpers (`newRestartCookieTestAssociation`, `issueRestartCookie`, `echoRestartCookiePacket`). As reference values it uses a fresh association from `newUnestablishedTestAssociation`.

1. Issue a restart cookie, then move every generation-state field away from its fresh value, under the lock the helper holds. The test sets the tag-independent fields directly and uses the owners' own methods where they exist:
   - initial TSN and RTT measurement TSN
   - inbound ledger
   - outbound ledger
   - outgoing reset owner, including one admitted marker
   - a queued control packet
   - a reconfiguration request
   - the completed peer RSN pair
   - a dormant inbound stream
   - `inbound.holdHeartbeat`
   - a closing reply
   - five of the six flags
   - `ackState`
   - a measured RTT and SRTT
   - the RACK reordering window
   - burst mitigation

   It leaves `shutdownCompletePending` clear, because `handleCookieEcho` refuses the COOKIE ECHO while it is set (`association.go:2465`).
2. Echo the cookie through `handleCookieEcho`, and assert a single COOKIE ACK and generation 1.
3. Assert each field's fresh value:
   - the tag, initial TSN and RTT measurement TSN from the INIT ACK
   - the inbound ledger equal to a fresh ledger reset to the peer's initial TSN minus one
   - the outbound ledger and outgoing reset owner equal to fresh ones built from the TSN
   - a different, empty pending queue
   - a fresh control queue
   - no reconfiguration requests
   - a zero completed peer RSN pair
   - dormant inbound streams, inbound packet, RTO manager, RACK detector and burst mitigation equal to the fresh association's
   - nil closing replies
   - all six flags clear
   - `ackState` idle
   - SRTT zero

**What it catches:** any generation-state field the restart stops resetting, including the thirteen statements no existing test pins. It is the evidence that the moved statements still take effect.

**What it misses:**

- The constructor path. The full suite constructs every test association through it, and the constructor's values are unchanged by inspection of decision 1.
- Field order inside the restart. Decision 5 argues it unobservable.
- `shutdownCompletePending` on the restart path, where it is always already clear.

The probe passed at `626f52d` and on a prototype of P1. The prototype (33 lines added, 36 removed in `association.go`) also passed the package suite and the pinned lint at `626f52d`. Preserve every existing test unchanged.

Budget: one new test with one row. No guard mutation, timing threshold, repetition, platform matrix or focused race run. One review and at most one replacement.

**Dispatch context and slice audit.**

Supply:

- this slice, the Decision and the census
- `association.go` for the struct, the constructor, `setPeerInit`, `establish`, `restartAssociation` and `handleCookieEcho`'s opening guard
- the reset methods named under Current shape
- `stream.go:655–687` and `blocking_write_gate.go:119–126` for decision 5
- the restart test helpers in `association_restart_cookie_test.go`

The change is about seventy lines in one file plus one test, and fits one context with room for review fixes.

**Strongest split:** land the method for the restart first and adopt it in the constructor second. Rejected: the first half would leave the constructor's literal as the second list. The second half is a few lines, and two slices would carry the same review twice. *Revisit if:* none: rejected on merit.

**Strongest merge:** fold P1 into the deferred inbound reset responder, which also edits restart-time state. Rejected: that candidate waits on issue #28 and changes behaviour, while this prefactor is independently green now. *Revisit if:* none: rejected on merit.

There is no blocking edge.

**Stop conditions.**

Stop for re-audit, and do not adapt, if on the dispatch base:

- `restartAssociation` or the constructor differs from `626f52d` other than by added generation-state resets handled as above
- the struct gains a field that is neither in the census nor generation state reset in a decision 1 form
- `handleCookieEcho`'s opening guard has changed

Stop for decision:

- if the characterization test cannot pass before the first production edit
- if preserving behaviour needs a fallible step inside the method, a restart-only transition inside it, an edit to an existing test, or a change to `setPeerInit` or `establish`
- if any moved statement turns out to be read between its old and new position

## Acceptance criteria

- [ ] In non-test code, the constructor and `restartAssociation` each call the method exactly once, and neither assigns or resets any field of the census's generation-state row itself. *Domain:* the two functions at the merge head. *Owner:* the method. *Guarantee:* universal by inspection. *Evidence:* reading the two function bodies against the census.
- [ ] `newInboundTSNLedger(` has exactly one non-test call site, in the constructor. *Domain:* non-test Go source at the merge head. *Owner:* the constructor. *Guarantee:* universal. *Evidence:* text search.
- [ ] The method takes the tag, the initial TSN and an empty pending queue; it cannot fail, reads no settings or peer state, and its doc comment names the census groups. `restartAssociation` still validates the pending queue before its first mutation. *Domain:* the method and `restartAssociation` at the merge head. *Owner:* the method. *Guarantee:* universal by inspection. *Evidence:* reading the two functions.
- [ ] `TestAcceptedRestartBeginsFreshGenerationState` is the slice's first commit, passes on the base and on the merge head, and is unchanged between them. Every existing test passes unmodified. *Domain:* the package's tests at the base and the merge head. *Owner:* the diff. *Guarantee:* universal over the diff. *Evidence:* the diff's test files and the full suite under `task preflight`.
- [ ] The diff adds no type, file, field, Go interface type or exported identifier, and changes neither `setPeerInit` nor `establish`. *Domain:* the diff. *Owner:* the diff. *Guarantee:* universal by inspection. *Evidence:* reading the diff.

## Validation gates

**P1:** `go test -count=1 -run 'Test(AcceptedRestart|AssociationRestartCookieEcho|AssociationPeerRestartEndToEnd|InboundPacket|AssociationOutgoingResetSuspendsIdentifier|DirectionalStreamLimitsOutbound|Closing|RestartCookieSealer)' .` This runs in about a second.

Certify the exact candidate with `task preflight` and observe the hosted `ci-required` job on that head. No additional host matrix, repeat count or focused race run.

## Operating discipline

Apply the shared [review-loop](https://github.com/the-sarge/skills/blob/main/_shared/REVIEW-LOOP.md) and [contract-closure](https://github.com/the-sarge/skills/blob/main/_shared/CONTRACT-CLOSURE.md) baselines through `$implement-architecture-slice`, and use [design cost](https://github.com/the-sarge/skills/blob/main/_shared/DESIGN-COST.md) for alternatives. This repository has no review-loop or contract-closure overlay: neither `docs/REVIEW-LOOP.md` nor `docs/CONTRACT-CLOSURE.md` exists.

Apply the fork's live hosted checks and branch rules to the exact head, and diagnose a failure before rerunning. Before the first edit, compare the struct with the census, and the two writers with `626f52d`, and stop as the stop conditions say. Route a changed owner, a fallible method or a second PR through the shared stop procedure.

Use the glossary's terms: association generation, generation state, restart cookie, tie-tag, burst allowance, tail-loss recovery episode.
