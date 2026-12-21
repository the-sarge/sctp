<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# SCTP association

The vocabulary of one SCTP association as this library implements it: how an endpoint establishes and restarts the association, sends and receives DATA on streams, recovers from loss, and resets streams.

## Establishment and restart

**Ordinary state cookie**:
The opaque value a responder remembers and expects the peer to echo during initial establishment.
_Avoid_: handshake token, SNAP token

**Restart cookie**:
The authenticated cookie an established endpoint returns in INIT ACK to a peer's restart INIT, carrying the proposed new tags and the peer's INIT.
_Avoid_: HMAC cookie, stateless cookie, sealed blob

**Tie-tag**:
The verification tags of the association that was live when a restart cookie was issued; a restart is confirmed only while they still match.
_Avoid_: old tags, generation id

**Association generation**:
The count of accepted peer restarts; writes that began in an earlier generation are refused.
_Avoid_: epoch, version

**Generation state**:
The local half of what an association starts afresh in each association generation: its verification tag and initial TSN, outbound TSN accounting, queued and in-flight DATA and control, outgoing reset requests, the acknowledgement and shutdown obligations still owed, and the RTT and loss-recovery estimates. The peer's half, including inbound TSN accounting, comes from the peer's INIT; streams, configuration and the connection outlive a generation.
_Avoid_: per-restart state, session state

## Streams

**Stream instance**:
One handle's tenure of a stream identifier, from open to retirement. Outbound data, its abandonment policy and reset completion belong to the instance that produced them, not to whichever instance later holds the same identifier.
_Avoid_: stream generation, using the stream identifier as identity

**Outgoing reset request**:
This endpoint's request that the peer reset the incoming sequence of the named streams. The peer waits until its received cumulative TSN reaches or passes the sender's last TSN in the request. DATA, FORWARD-TSN and I-FORWARD-TSN can all advance that point.
_Avoid_: close, EOS

**Reset marker**:
The position in the send backlog that no later data on that stream may pass before its outgoing reset request is sent.
_Avoid_: empty DATA, nil chunk, barrier

**Sequence suspension**:
The period while an outgoing reset request for a stream identifier is queued or outstanding, during which no stream instance assigns a new SSN or MID on that identifier.
_Avoid_: reset pending, write freeze

## Sending

**Cumulative TSN ack point**:
The highest outbound TSN the peer has acknowledged contiguously.
_Avoid_: ack point, last acked

**Advanced peer ack point**:
The cumulative TSN ack point extended over the consecutive abandoned chunks that immediately follow it; FORWARD-TSN announces it. A chunk that is only gap-acknowledged does not extend it.
_Avoid_: forward TSN, advanced cum

**Outstanding TSN**:
An outbound TSN that has been sent and is not yet acknowledged, cumulatively or by a gap report.
_Avoid_: in flight (when gap-acknowledged chunks are meant too), assigned TSN

**Abandoned chunk**:
An outbound DATA chunk whose partial-reliability limit is exhausted, so it is never retransmitted and only a FORWARD-TSN can skip it.
_Avoid_: dropped, expired, lost

**Message lifetime**:
The time since the first transmission of a user message's first fragment, recorded when the sender assigns that fragment its TSN. Under timed partial reliability, the sender checks the lifetime before retransmission once every fragment has a TSN. It abandons the message if its lifetime reaches or exceeds the configured limit in whole milliseconds.
_Avoid_: age, since, TTL

**Message overlap**:
The sum of the full payload lengths of messages whose original transmissions span the same position in TSN assignment order, from the first assignment through assignment of the last remaining fragment inclusive. An unfinished message continues to count at every subsequent position in that association generation.
_Avoid_: outstanding bytes, receive credit

**Blocking-write reservation**:
In blocking-write mode, the association-wide claim held from the moment DATA enters the send backlog until the backlog next empties or writes are invalidated; while it is held, a later valid nonempty stream write waits.
_Avoid_: write lock, write token, write pending

## Receiving

**Received cumulative TSN**:
The highest inbound TSN at or below which every TSN has been received or forwarded past.
_Avoid_: peer last TSN, last TSN

**Duplicate TSN**:
A received TSN that is already held or already at or below the received cumulative TSN.
_Avoid_: dup packet, retransmission

**Fresh TSN**:
A received TSN above the received cumulative TSN, not already held, and within the TSN horizon.
_Avoid_: new TSN, valid TSN

**TSN horizon**:
The furthest TSN beyond the received cumulative TSN that the receiver will track.
_Avoid_: window, max offset

**Receive credit**:
The bytes an endpoint advertises it can still buffer (a_rwnd). This endpoint's receive credit limits what the peer sends; the peer's receive credit limits what this endpoint sends.
_Avoid_: rwnd (unqualified), buffer size, window

**Packet obligation**:
Something this endpoint owes the peer because of a packet it received: an acknowledgement, a control reply or a step of the shutdown exchange.
_Avoid_: reply (when acknowledgements and shutdown steps are meant too), pending response

**Packet completion**:
The point at which every chunk of a received packet has been processed and the packet obligations held for it are published or dropped; a packet cut short by the peer's ABORT never reaches it.
_Avoid_: completion (unqualified), end of packet, chunks end

## Congestion and loss recovery

**Congestion window**:
The sender's own limit on bytes outstanding, separate from the peer's receive credit.
_Avoid_: send window, cwnd budget

**Fast Recovery**:
The period after a loss reported by miss indications during which the congestion window is not cut again; it ends when the cumulative TSN ack point reaches its exit point, the highest outstanding TSN when it began, or at a retransmission timeout.
_Avoid_: recovery mode, FR state

**Probe timeout**:
The deadline after which the sender transmits a tail-loss probe to draw out an acknowledgement.
_Avoid_: TLP timer, heartbeat timer

**Tail-loss recovery episode**:
The period that starts at a probe timeout with DATA in flight and ends when the cumulative TSN ack point covers the last TSN assigned when it began; DATA bursts are capped by a burst allowance throughout.
_Avoid_: TLR active, TLR operation

**Burst allowance**:
The cap on DATA wire bytes for one outbound gather during a tail-loss recovery episode.
_Avoid_: TLR budget, quota

**Reordering window**:
Extra time beyond the newest delivered send time during which an earlier-sent chunk is still treated as reordered rather than lost.
_Avoid_: reoWnd, RACK window

**Newest delivered send time**:
The send time of the most recently sent chunk known to be delivered; RACK judges loss relative to it.
_Avoid_: delivered time, ack time

**Newest delivered RTT**:
The round-trip time measured for the newest delivered chunk; RACK's timer judges loss by elapsed time against it plus the reordering window.
_Avoid_: RACK.rtt (outside RFC quotes), latest RTT

**Stale expiry**:
A timer expiry delivered after the arming that scheduled it was cancelled or replaced; it must have no protocol effect.
_Avoid_: spurious timeout, race

**Shutdown drain**:
The phase after shutdown starts in which already-accepted outbound DATA must be acknowledged before SHUTDOWN or SHUTDOWN ACK may be sent.
_Avoid_: flush, graceful close
