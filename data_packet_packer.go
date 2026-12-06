// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

// dataBurstAllowance is shared by the DATA stages of a single gather. An
// active allowance admits the first placed chunk even if it exceeds the balance.
type dataBurstAllowance struct {
	enabled   bool
	remaining int64 // wire bytes multiplied by tlrUnitsPerMTU
	used      bool
}

func (a *dataBurstAllowance) charge(wireBytes int64) bool {
	if !a.enabled {
		return true
	}

	amount := wireBytes * tlrUnitsPerMTU
	if a.used && a.remaining < amount {
		return false
	}

	a.remaining = max(0, a.remaining-amount)
	a.used = true

	return true
}

// dataPacketPacker owns the admitted groups for one outbound DATA stage. The
// caller holds the Association lock and commits each admitted chunk's send state
// before offering another. The groups retain those same chunks for marshaling.
type dataPacketPacker struct {
	mtu         uint32
	allowance   *dataBurstAllowance
	groups      [][]chunk
	packetBytes int64
}

// place records the chunk's packet and charges its incremental wire size. A
// refusal leaves both the groups and the allowance unchanged.
func (p *dataPacketPacker) place(payload *chunkPayloadData) bool {
	chunkBytes := int64(payload.chunkSizeInPacket())
	firstPacketBytes := int64(commonHeaderSize) + chunkBytes
	if firstPacketBytes > int64(p.mtu) {
		return false
	}

	startPacket := len(p.groups) == 0 || p.packetBytes+chunkBytes > int64(p.mtu)
	wireBytes := chunkBytes
	if startPacket {
		wireBytes = firstPacketBytes
	}
	if !p.allowance.charge(wireBytes) {
		return false
	}

	if startPacket {
		p.groups = append(p.groups, nil)
		p.packetBytes = 0
	}
	last := len(p.groups) - 1
	p.groups[last] = append(p.groups[last], payload)
	p.packetBytes += wireBytes

	return true
}
