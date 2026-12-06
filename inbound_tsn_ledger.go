// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"fmt"
	"math/bits"
	"strings"
)

type inboundTSNClass uint8

type inboundTSNLedger struct {
	tailTSN           uint32
	heldCount         int
	tsnBitmask        []uint64
	dupTSN            []uint32
	maxTSNOffset      uint32
	sackEntryCapacity int

	cumulativeTSN uint32
}

const (
	inboundTSNFresh inboundTSNClass = iota
	inboundTSNDuplicate
	inboundTSNBeyondHorizon
)

// selectiveAckEntryCapacity returns the maximum combined number of Gap Ack
// Blocks and Duplicate TSNs that fit in one SACK chunk for mtu.
func selectiveAckEntryCapacity(mtu uint32) int {
	const headerSize = commonHeaderSize + chunkHeaderSize + selectiveAckHeaderSize
	if mtu <= headerSize {
		return 0
	}

	// Chunk Length: 16 bits
	// https://www.rfc-editor.org/rfc/rfc9260.html#section-3.2
	// "Gap Ack Block Start: 16 bits", "Gap Ack Block End: 16 bits",
	// and "Duplicate TSN: 32 bits".
	// https://www.rfc-editor.org/rfc/rfc9260.html#section-3.3.4
	return int(min(mtu-headerSize, 65535-chunkHeaderSize-selectiveAckHeaderSize) / 4)
}

func newInboundTSNLedger(maxTSNOffset uint32, sackEntryCapacity int) *inboundTSNLedger {
	maxTSNOffset = ((maxTSNOffset + 63) / 64) * 64
	if sackEntryCapacity < 0 {
		sackEntryCapacity = 0
	}

	// Size the bitmask ring to a power-of-two word count so (tsn/64)%len(tsnBitmask)
	// stays continuous across uint32 wrap without changing the logical TSN horizon.
	ringWords := uint32(1)
	if words := maxTSNOffset / 64; words > 1 {
		ringWords = uint32(1) << bits.Len32(words-1)
	}

	return &inboundTSNLedger{
		tsnBitmask:        make([]uint64, ringWords),
		maxTSNOffset:      maxTSNOffset,
		sackEntryCapacity: sackEntryCapacity,
	}
}

// reset re-initializes the received cumulative TSN and discards all held TSNs
// and retained duplicate TSN reports while keeping the construction-time horizon
// and SACK entry capacity.
func (l *inboundTSNLedger) reset(cum uint32) {
	l.cumulativeTSN = cum
	l.tailTSN = cum
	l.heldCount = 0
	clear(l.tsnBitmask)
	l.dupTSN = nil
}

// classify classifies an inbound TSN as beyond the TSN horizon, a duplicate
// TSN, or a fresh TSN. Duplicate TSNs are retained up to the SACK entry
// capacity fixed at construction.
func (l *inboundTSNLedger) classify(tsn uint32) inboundTSNClass {
	if sna32GT(tsn, l.cumulativeTSN+l.maxTSNOffset) {
		return inboundTSNBeyondHorizon
	}

	if sna32LTE(tsn, l.cumulativeTSN) || isHeldTSN(l, tsn) {
		if len(l.dupTSN) < l.sackEntryCapacity {
			l.dupTSN = append(l.dupTSN, tsn)
		}

		return inboundTSNDuplicate
	}

	return inboundTSNFresh
}

// record records a fresh TSN in the ledger. It returns false without recording
// a duplicate if the TSN is beyond the horizon, already at or below the
// received cumulative TSN, or already held.
func (l *inboundTSNLedger) record(tsn uint32) bool {
	if sna32GT(tsn, l.cumulativeTSN+l.maxTSNOffset) {
		return false
	}

	if sna32LTE(tsn, l.cumulativeTSN) || isHeldTSN(l, tsn) {
		return false
	}

	index, offset := int(tsn/64)%len(l.tsnBitmask), tsn%64
	l.tsnBitmask[index] |= (1 << offset)
	l.heldCount++
	if sna32GT(tsn, l.tailTSN) {
		l.tailTSN = tsn
	}

	return true
}

// highestHeld returns the highest TSN currently held above the received
// cumulative TSN, or false when no TSNs are held.
func (l *inboundTSNLedger) highestHeld() (uint32, bool) {
	if l.heldCount == 0 {
		return 0, false
	}

	return l.tailTSN, true
}

// advance moves the received cumulative TSN forward over all contiguous held
// TSNs starting at cumulative+1, returning true if the cumulative point moved.
func (l *inboundTSNLedger) advance() bool {
	if l.heldCount == 0 {
		return false
	}

	var advanced bool
	for l.heldCount > 0 {
		tsn := l.cumulativeTSN + 1
		if sna32GT(tsn, l.tailTSN) {
			break
		}

		index, offset := int(tsn/64)%len(l.tsnBitmask), tsn%64
		bit := uint64(1) << offset
		if l.tsnBitmask[index]&bit == 0 {
			break
		}

		l.tsnBitmask[index] &^= bit
		l.heldCount--
		l.cumulativeTSN = tsn
		advanced = true
	}

	return advanced
}

// forward applies a peer FORWARD-TSN or I-FORWARD-TSN new cumulative TSN.
// It returns stale=true without mutating state when newCum does not strictly
// advance past the received cumulative TSN.
func (l *inboundTSNLedger) forward(newCum uint32) bool {
	if !sna32LT(l.cumulativeTSN, newCum) {
		return true
	}

	if l.heldCount == 0 || sna32LTE(l.tailTSN, newCum) {
		clear(l.tsnBitmask)
		l.heldCount = 0
		l.cumulativeTSN = newCum
		l.tailTSN = newCum

		return false
	}

	clearLedgerTSNRange(l, l.cumulativeTSN+1, newCum)
	l.cumulativeTSN = newCum
	if l.heldCount == 0 {
		l.tailTSN = newCum
	}

	return false
}

// sack returns the received cumulative TSN, gap ack blocks prioritized up to
// the construction-time SACK entry capacity, and retained duplicate TSN reports
// truncated to the remaining capacity, then clears retained duplicate reports.
func (l *inboundTSNLedger) sack() (uint32, []gapAckBlock, []uint32) {
	gaps := collectLedgerGapAckBlocks(l, l.sackEntryCapacity)
	duplicates := l.dupTSN
	l.dupTSN = nil
	if len(duplicates) > 0 {
		remaining := l.sackEntryCapacity - len(gaps)
		if remaining <= 0 {
			duplicates = nil
		} else if len(duplicates) > remaining {
			duplicates = duplicates[:remaining]
		}
	}

	return l.cumulativeTSN, gaps, duplicates
}

// cumulative returns the received cumulative TSN.
func (l *inboundTSNLedger) cumulative() uint32 {
	return l.cumulativeTSN
}

// hasGaps reports whether any TSNs are currently held above the received
// cumulative TSN.
func (l *inboundTSNLedger) hasGaps() bool {
	return l.heldCount > 0
}

func (l *inboundTSNLedger) gapAckBlocksString() string {
	gapAckBlocks := collectLedgerGapAckBlocks(l, l.heldCount)
	var str strings.Builder
	fmt.Fprintf(&str, "cumTSN=%d", l.cumulativeTSN)
	for _, block := range gapAckBlocks {
		fmt.Fprintf(&str, ",%d-%d", block.start, block.end)
	}

	return str.String()
}

func isHeldTSN(ledger *inboundTSNLedger, tsn uint32) bool {
	if ledger.heldCount == 0 || sna32LTE(tsn, ledger.cumulativeTSN) || sna32GT(tsn, ledger.tailTSN) {
		return false
	}

	index, offset := int(tsn/64)%len(ledger.tsnBitmask), tsn%64

	return ledger.tsnBitmask[index]&(1<<offset) != 0
}

func clearLedgerTSNRange(ledger *inboundTSNLedger, startTSN, endTSN uint32) {
	for remaining := endTSN - startTSN + 1; remaining > 0; {
		offset := startTSN % 64
		count := min(remaining, 64-offset)
		mask := ^uint64(0)
		if count < 64 {
			mask = ((uint64(1) << count) - 1) << offset
		}

		index := int(startTSN/64) % len(ledger.tsnBitmask)
		cleared := ledger.tsnBitmask[index] & mask
		ledger.tsnBitmask[index] &^= mask
		ledger.heldCount -= bits.OnesCount64(cleared)

		startTSN += count
		remaining -= count
	}
}

func collectLedgerGapAckBlocks(ledger *inboundTSNLedger, maxBlocks int) (gapAckBlocks []gapAckBlock) {
	var ackBlock gapAckBlock

	if ledger.heldCount == 0 || maxBlocks <= 0 {
		return nil
	}

	// RFC 9260 section 3.3.4: Gap Ack Blocks report received TSNs greater than
	// the Cumulative TSN Ack and up to the highest TSN newly received.
	startTSN, endTSN := ledger.cumulativeTSN+1, ledger.tailTSN
	var findEnd bool
	for tsn := startTSN; sna32LTE(tsn, endTSN) && len(gapAckBlocks) < maxBlocks; {
		index, offset := int(tsn/64)%len(ledger.tsnBitmask), int(tsn%64)
		if !findEnd { //nolint:nestif
			// Find first received TSN as start.
			if nonZeroBit, ok := getFirstNonZeroBit(ledger.tsnBitmask[index], offset, 64); ok {
				//nolint:gosec // G115
				ackBlock.start = uint16(tsn + uint32(nonZeroBit-offset) - ledger.cumulativeTSN)
				tsn += uint32(nonZeroBit - offset) //nolint:gosec // G115
				findEnd = true
			} else {
				// No result, find start bits in next uint64 bitmask.
				tsn += uint32(64 - offset) //nolint:gosec // G115
			}
		} else {
			if zeroBit, ok := getFirstZeroBit(ledger.tsnBitmask[index], offset, 64); ok {
				//nolint:gosec // G115
				ackBlock.end = uint16(tsn + uint32(zeroBit-offset) - 1 - ledger.cumulativeTSN)
				tsn += uint32(zeroBit - offset) //nolint:gosec // G115
				if sna32LTE(tsn, endTSN) {
					gapAckBlocks = append(gapAckBlocks, gapAckBlock{
						start: ackBlock.start,
						end:   ackBlock.end,
					})
				}
				findEnd = false
			} else {
				tsn += uint32(64 - offset) //nolint:gosec // G115
			}

			// No zero bit at the end, close and append the last gap.
			if sna32GT(tsn, endTSN) {
				ackBlock.end = uint16(endTSN - ledger.cumulativeTSN) //nolint:gosec // G115
				gapAckBlocks = append(gapAckBlocks, gapAckBlock{
					start: ackBlock.start,
					end:   ackBlock.end,
				})

				break
			}
		}
	}

	return gapAckBlocks
}

func getFirstNonZeroBit(val uint64, start, end int) (int, bool) {
	idx := bits.TrailingZeros64(val >> uint64(start)) //nolint:gosec // G115

	return idx + start, idx+start < end
}

func getFirstZeroBit(val uint64, start, end int) (int, bool) {
	return getFirstNonZeroBit(^val, start, end)
}
