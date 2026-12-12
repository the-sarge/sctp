<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# Handshake negotiation implementation plan

**Date** 2026-12-12 · **Status** Accepted for implementation · **Track** 1 of 3, HS in the [December 12 SCTP program](2026-12-12-sctp-architecture.md) · **Depends on** None.

**Normative scope** The current decision, HS1 contract, acceptance and preservation evidence, blockers and stops below. **Audit history** None for this new slice. **Related decisions** [Stream limits L1](2026-12-05-stream-limits.md), [configuration and establishment G2–G3](2026-12-06-configuration-establishment.md), [generation state P1](2026-12-07-generation-state.md) and [packet obligations](2026-12-07-inbound-packet-obligations.md).

## Goal

An endpoint can initiate an association while it answers a peer's INIT. The association must settle on the peer settings belonging to the exchange that completes. A successful opening must let both ends exchange the first message. Extend the existing selection of directional stream counts at this seam.

## Current shape

Verified 2026-12-12 at the [source baseline](https://github.com/the-sarge/sctp/tree/c16605b0408ca4716889e1bee8526bcb3675e1d5). Use the named functions if line numbers move.

- `association.go:958–988,993–1008,2102–2149` calculates counts and applies the peer verification tag and its presence, received cumulative TSN, receive credit, congestion settings, extension bits and outbound checksum permission. Interleaving selects the pending queue policy and payload limit. The local receive checksum permission is separate at `1384–1395`.
- `handleInit` at `association.go:2182–2240` and `handleInitAck` at `2382–2438` both overwrite those peer settings. Only the counts are tied to different exchanges. Equal counts can reuse a responder cookie even when the peer identity changes. `sendCookieEcho` at `1081–1097` reads the shared tag again on T1-cookie expiry at `4431–4437`.
- `handleCookieEcho` at `association.go:2516–2553` and `handleCookieAck` at `2608–2625` pass only counts to `establish` at `1035–1056`. The reply and subsequent DATA use the shared tag at `3610–3618`. The existing crossed cases in `association_stream_counts_test.go:122–206` distinguish counts but use the same peer tag and starting TSN.
- The association validates ports and tags at `association.go:2344–2379,4284–4319`. The writer drains control later at `1874–1895`. Checksum choice occurs at `1379–1382` and `packet.go:209–249`. Matching a tag alone cannot identify which same-tag offer authorized a zero checksum.

## Decision

**Owner's design, adopted.** Replace the two count-only candidates inside the locked association with two pending exchanges. Store scalar peer facts by value with each effective count pair. Use the existing decoders and extension and checksum interpretation. The active exchange owns the accepted INIT ACK and its outgoing COOKIE ECHO. The responder exchange owns the peer INIT and the ordinary state cookie returned in INIT ACK. Keep the original local offer through both openings. No raw packet retained as a second source of settings. No new wire fields.

1. Preserve acceptance checks, timer effects, validation order and error causes. In particular, keep scheduler validation on receipt and the existing ordering relative to the missing-cookie error at `association.go:2407–2425`. Only a successfully accepted offer can replace its pending candidate. Ports stay with the association. The first passive INIT learns them. Preserve current provisional behavior for reflected tags, including the separate known-tag bit. Provisional fields support pre-establishment processing only. Confirmation and active retry must read their own proposal.
2. Compare the responder's effective counts, tag, initial TSN, advertised receive credit, parsed extension bits and outbound zero-checksum permission. Reuse the opaque cookie for an equivalent proposal. Replace an incompatible proposal and its cookie together only after successful creation. A superseded echo cannot select the replacement. No comparison of raw parameter order. Form INIT ACK from this proposal and the unchanged local offer. Both first send and retry of COOKIE ECHO target the active proposal, even if an INIT has intervened.
3. The first accepted COOKIE ACK selects active. A matching ordinary COOKIE ECHO selects responder. At the shared settlement point install that selection under the association lock before publishing ESTABLISHED, building COOKIE ACK, processing bundled DATA or notifying a caller. Use one peer-application path for the tag and presence, initial TSN minus one with wrapping, receive credit, initial congestion state, extension choices and send checksum permission. Derive the scheduler mode, payload limit and mutually exclusive forward modes from that selection and local settings. Preserve the queue's atomic validation at `pending_queue.go:405–435`. If a changed mode cannot be installed, propagate the existing handshake failure without publishing success. Do not add factory calls on an unchanged mode.
4. Keep queued replies bound to their recipient. Preserve the existing different-tag checksum fallback, the mandatory CRC for INIT and COOKIE ECHO and the local receive setting. A queued ordinary INIT ACK whose peer did not permit a zero checksum must still require a CRC if a later same-tag offer permits zero before drain. Carry that restriction with the reply if needed. Preserve negotiated behavior in ordinary single exchanges. Preserve the existing acknowledgement of a valid repeated responder cookie after either completion, including same-peer crossed offers with different counts. No late completion can reinstall a proposal or reset an established ledger. Clear pending candidates on settlement and teardown (`association.go:1047–1053,1250–1265`). Preserve the one-result and close paths (`4585–4609`).

**Why both orders matter.** [RFC 9260 §5.2.1](https://www.rfc-editor.org/rfc/rfc9260.html#section-5.2.1) addresses crossed openings. [Section 5.2.4, Action B](https://www.rfc-editor.org/rfc/rfc9260.html#section-5.2.4) specifically accounts for a peer answering before initiating with a different tag. This plan applies L1's exchange selection to the remaining peer facts. It does not broaden the restart contract.

**Do not do this.** Always choosing the first or last arrival loses one completion order. Rejecting every different tag excludes legitimate overlapping attempts. Restoring only counts or the tag can pair the wrong TSN or feature mode with it. A second negotiator, detached cache, new cookie encoding or public switch adds synchronization or compatibility obligations. **Revisit if** `none: rejected on merit` for each.

**Non-goals.** No changes to the advertised local INIT, public configuration, acceptance rules for packets, ordinary cookie format, authenticated restart and tie-tags, out-of-band SNAP semantics, callback policy, timer scheduling, generation reset, packet discard guard or general protocol coverage. Preserve the existing SNAP and restart callers at `association.go:978–989,2299–2340,2555–2605`.

## Slice graph

| Slice | Disposition | Delivery | Blocked by | Temporary seam to remove |
| --- | --- | --- | --- | --- |
| HS1 | New | Select peer state at confirmation and preserve it through retries and first delivery | None | None |

## Implementation slices

### Slice HS1 — Bind peer settings to the confirming cookie exchange

**Delivery and existing work.** New slice. Retain merged L1, scheduler setup, generation, verification-tag and cleanup behavior. No open implementation to carry. The separate [held-cookie discard question (#153)](https://github.com/the-sarge/sctp/issues/153) concerns trailing chunks during restart and stays outside HS1. **Blocked by** None.

**Single owner and authority.** Association owns proposals, selection and publication under its existing lock. The inbound ledger owns its received cumulative TSN, the congestion window its reset and the pending queue its validated mode. No new persisted authority. Both ordinary constructors and completions, the T1 retry, duplicate response and teardown are covered together. SNAP and restart retain their immediate peer-application paths. **Transitional seams** None. Two proposals describe two distinct exchanges and are discarded on settlement. Existing provisional state cannot select the winner. No mutable copy lives on a timer or worker.

**Blast radius and artifacts.** Shipped behavior comprises peer selection, retry and reply construction and any private reply checksum restriction. Verification aids are focused Go tests and fixture adjustments. Plans and receipts are process metadata. No new required safety enforcement or blocking maintained aid. Bounded scalar storage replaces the count-only candidates. No new goroutine, lock, queue, dependency, public interface, schema or persistent state. Preserve errors, callback order, existing port and tag checks, ordinary cookie opacity, restart authentication and mandatory checksums. Only inconsistent peer selection and its consequences change. No untraced effect accepted.

**Representation contract.** Universal over typed, accepted ordinary in-band INIT and INIT ACK facts for a single association port pair through CLOSED, COOKIE-WAIT, COOKIE-ECHOED and first establishment, plus the named duplicate and rejection paths. Packet and chunk decoding, `checkPacket`, `validPacketForAssociation`, `chunkInit.check`, `chunkInitAck.check` and the existing cookie match own admission. The association owns the typed proposals. This is a guarantee about the selected state, with example-level delivery evidence on cooperative endpoints and delayed packets. No universal claim about arbitrary datagrams, traffic frequency, hostile peers, transport availability or deployed WebRTC applications.

**Contract closure.** A wrong selection can break delivery through two independent completion paths. The invariant is that the shared association settlement installs the complete accepted proposal for the confirming exchange. Both original observations require this same selection, including when counts and options match. They are the two initial semantic classes below. Neither was covered by the prior counts-only contract. No earlier attempted repair of this invariant is assumed.

| Class | Disposition and enforcement | Terminating evidence and status |
| --- | --- | --- |
| Active confirms after a delayed INIT | Association selects the accepted INIT ACK despite later responder staging | HS-A below, covered by the planned regression |
| Responder confirms after a delayed INIT ACK | Same settlement selects the INIT behind the echoed ordinary cookie, including its tag and sequence | HS-B below, covered by the planned regression |
| T1-cookie during overlap, queued ordinary acknowledgement | Association sends the active echo to its peer and retains required CRC on a delayed reply | One retry in HS-A and one same-tag deferred drain in HS-C, covered |
| Equivalent, replaced or ignored offer | Association reuses only an equivalent cookie and ignores superseded echoes, wrong ports and unaccepted ACKs | HS-C and existing directional tests, rejected inputs leave candidates intact |
| Late duplicate or failed completion | Association preserves the settled selection, rejects publication after scheduler failure and retains one result | Existing directional, scheduler and handshake tests plus HS-C, covered |
| Ordinary single opening, SNAP and restart | Preserve single opening. SNAP and authenticated restart remain outside candidate selection | Early-order controls and existing SNAP, tag and restart tests, preservation only |

**TDD and evidence budget.** First capture HS-A and HS-B using the existing test constructors with pinned tags and TSNs, real client/server loops over paired in-memory connections and controlled delivery under `testing/synctest`. Relay the library's packets on one port pair. Use A at tag 101 and TSN 1000, an earlier B at 202 and 2000, current B at 303 and 3000. Close the earlier endpoint after capturing its packet. Compare each order with its early delivery control. In HS-A deliver the earlier INIT before the current INIT ACK. In HS-B deliver the earlier INIT ACK before the current INIT. Keep normal, single-attempt openings covered by the existing tests. Run the two order pairs with interleaving off and on because they exercise distinct payload and scheduler paths. No sleeps against wall time.

- **HS-A.** Hold the earlier B's INIT. A opens with current B and sends COOKIE ECHO. Hold B's COOKIE ACK, deliver the earlier INIT to A and collect its INIT ACK. Check one T1-cookie retry still targets current B, then release the confirmation. For an unobstructed first delivery observation, release the held confirmation independently of whether the retry reaches the current peer. The baseline can report two established ends while A sends DATA with tag 202. Check the first data independently of the retry assertion so this failure remains observable.
- **HS-B.** Earlier B answers A's INIT. Current B initiates before that answer reaches A. Deliver its INIT to A, then the older INIT ACK, then current B's echo of A's cookie. The baseline acknowledges the wrong tag and starts at received cumulative TSN 1999. Require tag 303 and 2999 before DATA. In both families require the right tags, both ready, and first messages read in both directions. Route confirmations and subsequent data only between current endpoints. These tests catch delivery failures but cannot inspect dormant proposals.
- **HS-C.** Extend the existing locked directional tests with one equal-count change of peer facts, including distinct initial TSN, credit, extensions and checksum choice on the same tag. Hold the first reply through replacement from a peer omitting zero-checksum support to one offering it, verify the first reply's CRC at drain, reject its old echo, confirm the current one, then exercise the late other completion. Retain the peer tag and counts in this row to isolate the other differences. Check the winner's ledger, credit, slow-start threshold, payload size, forward modes and send/receive checksum directions. Include one conflicting active and responder feature choice at confirmation so the non-latest settings are observable. Extend the scheduler failure case for a mode change at confirmation. Retain the existing wrong-port, missing-cookie, equivalent-cookie, restart and close cases. Adapt synthetic count or extension seeds at `association_stream_counts_test.go:178–181` and `association_test.go:1104–1140,9249–9258` to stage real proposals. Direct handlers alone cannot establish delivery.

Stop evidence after these cases, the focused checks and standard certification. No mutations, extra platforms, repetitions, timing experiments, new harness or maintained aid. One fresh review and at most one ordinary replacement under the shared protocol.

**Dispatch context and slice audit.** One fresh context covers this plan, L1 selection, G2 atomic setup, P1 peer ownership, the cited handlers, packet marshal, queue transition and named tests. There is no unresolved implementation history or governing diff. The change is bounded to two pending values, their existing consumers and regression tests. **Do not do this.** Splitting by direction or separating retries from confirmation would leave a shared selector with two inconsistent rules. A count-only prefactor already exists. Merging the local INIT cleanup or RT1 would mix outgoing construction or test-only setup into an independent repair. **Revisit if** `none: rejected on merit` for each. Neither adjacent slice produces a dependency.

**Approach stops.** Stop if coherent settlement requires changing ordinary or restart cookie formats, packet admission, the local offer, validation error precedence, a second durable owner, new cross-context coordination or a wider lifecycle change. Apply shared stops to findings from both review and verification.

## Acceptance criteria

- [ ] The accepted exchange determines the installed peer facts and first delivery in HS-A and HS-B, including the reversed-order controls.
- [ ] HS-A demonstrates that an active retry uses its peer's tag. HS-C demonstrates correct cookie reuse, reply checksum choice and late completion behavior. A failed scheduler transition publishes no success.
- [ ] Directional counts, one-result cleanup, tag checks, ordinary establishment, SNAP and authenticated restart retain their specified behavior.

## Validation gates

Run the new `TestHandshakeExchangeSelection` cases and the cited preservation tests with `go test -race -run '^Test(HandshakeExchangeSelection|DirectionalStreamLimitsNegotiation|AssociationInterleaving.*|AssociationHandshakeCompletesOnce|Association_ZeroChecksum|AssociationSNAP.*|AssociationRestartCookieEcho|AcceptedRestart.*|AssociationPeerRestartEndToEnd|InboundPacketVerificationTag|ReflectedChunkBeforePeerTagKnown|AssocT1.*|AssocHandleInit|AssociationEmptyUserDataBundledWithCookieAck)$' .`. Then `task preflight` covers the full suite and race, lint, dependency and platform checks. Use the repository's `ci-required` job for the same head.

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern this slice. There are no `Review-loop exception:` entries in `AGENTS.md`. Apply the shared design-cost reference in any permitted re-audit. The protocols govern representation and artifact gates, finite evidence and review budgets, semantic families, approach stops across review and verification, diagnosis before reruns, local certification of the pushed head and base, hosted CI on that head, merge, the dev-journal completion account and pointer-based tracking. Keep the contract here and the live issue and task state in the tracker and OmniFocus.
