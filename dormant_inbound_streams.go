// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// dormantInboundStreams tracks ordered receive cursors for streams that have
// not been published. The association holds its lock during all operations.
type dormantInboundStreams struct {
	bySID map[uint16]dormantInboundStream
}

type dormantInboundStream struct {
	nextSSN    uint16
	nextMID    uint32
	suppressed bool
}

func (d *dormantInboundStreams) advanceSSN(sid, skipped uint16) {
	state := d.bySID[sid]
	if state.suppressed || !sna16LTE(state.nextSSN, skipped) {
		return
	}

	state.nextSSN = skipped + 1
	d.store(sid, state)
}

func (d *dormantInboundStreams) advanceMID(sid uint16, skipped uint32) {
	state := d.bySID[sid]
	if state.suppressed || !sna32LTE(state.nextMID, skipped) {
		return
	}

	state.nextMID = skipped + 1
	d.store(sid, state)
}

func (d *dormantInboundStreams) initialCursors(sid uint16) (uint16, uint32) {
	state := d.bySID[sid]

	return state.nextSSN, state.nextMID
}

func (d *dormantInboundStreams) consume(sid uint16) {
	delete(d.bySID, sid)
}

func (d *dormantInboundStreams) suppress(sid uint16) {
	d.store(sid, dormantInboundStream{suppressed: true})
}

func (d *dormantInboundStreams) suppressKnown() {
	// Membership matters even when an ordered cursor has wrapped to zero.
	for sid := range d.bySID {
		d.bySID[sid] = dormantInboundStream{suppressed: true}
	}
}

func (d *dormantInboundStreams) discard() {
	d.bySID = nil
}

func (d *dormantInboundStreams) store(sid uint16, state dormantInboundStream) {
	if d.bySID == nil {
		d.bySID = make(map[uint16]dormantInboundStream)
	}
	d.bySID[sid] = state
}
