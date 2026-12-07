// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "time"

const (
	defaultRackMinRTTWindow = 30 * time.Second
	defaultRackWCDelAck     = 200 * time.Millisecond // WCDelAckT, RACK for SCTP section 2C
	rackPTOExtraMultiFlight = 2 * time.Millisecond
	rackPTOFallbackDuration = time.Second
	rackDSACKPersistCount   = 16
)

// rackDeliveredNewest carries the newest delivered chunk reported by an
// acknowledgement pass.
type rackDeliveredNewest struct {
	found          bool
	sendTime       time.Time
	origTSN        uint32
	ackReceiptTime time.Time
}

// rackRecoveryInput carries the association's recovery state into onAck as values.
type rackRecoveryInput struct {
	inFastRecovery bool
	t3Running      bool
}

// rackDetector owns RACK's transmission-order list, newest delivered RTT and
// send time, reordering observation, reordering window and persistence,
// unconsumed completed-recovery count, windowed RTT minimum, and PTO duration
// calculation for one association.
//
// All methods are synchronous and must be called under the association lock.
// Association retains marking returned chunks for retransmission, burst
// mitigation and congestion window reactions, probe action selection, and
// arming the RACK/PTO timer loop.
type rackDetector struct {
	// Configuration policy preserved across reset.
	minRTTWindowDur    time.Duration
	reorderingFloorDur time.Duration
	wcDelAck           time.Duration

	// Dynamic RACK state cleared by reset.
	minRTTWindowed          *windowedMin
	currentReorderingWindow time.Duration
	observedMinRTT          time.Duration
	newestDeliveredRTT      time.Duration
	deliveredSendTime       time.Time
	highestDeliveredTSN     uint32
	hasDeliveredTSN         bool
	hasObservedReordering   bool
	keepInflatedRecoveries  int
	unconsumedRecoveries    int

	// Intrusive transmission-order list links (chunkPayloadData.rackPrev/rackNext/rackInList).
	xmitHead *chunkPayloadData
	xmitTail *chunkPayloadData
}

func newRACKDetector(settings rackSettings) rackDetector {
	minRTTWindow := defaultRackMinRTTWindow
	if settings.rackMinRTTWnd != nil && settings.rackMinRTTWnd.rackMinRTTWnd > 0 {
		minRTTWindow = settings.rackMinRTTWnd.rackMinRTTWnd
	}

	wcDelAck := settings.rackWCDelAck
	if wcDelAck <= 0 {
		wcDelAck = defaultRackWCDelAck
	}

	return rackDetector{
		minRTTWindowDur:    minRTTWindow,
		reorderingFloorDur: settings.rackReoWndFloor,
		wcDelAck:           wcDelAck,
		minRTTWindowed:     newWindowedMin(minRTTWindow),
	}
}

func (rd *rackDetector) ensureMinRTTWindow() {
	if rd.minRTTWindowed != nil {
		return
	}

	windowDur := rd.minRTTWindowDur
	if windowDur <= 0 {
		windowDur = defaultRackMinRTTWindow
		rd.minRTTWindowDur = windowDur
	}

	rd.minRTTWindowed = newWindowedMin(windowDur)
}

// sent appends an original transmission to the transmission-order list.
func (rd *rackDetector) sent(chunk *chunkPayloadData) {
	rd.insert(chunk)
}

// retransmitted moves a retransmitted chunk to the tail of the
// transmission-order list.
func (rd *rackDetector) retransmitted(chunk *chunkPayloadData) {
	rd.remove(chunk)
	rd.insert(chunk)
}

// delivered removes an acknowledged chunk from the transmission-order list.
func (rd *rackDetector) delivered(chunk *chunkPayloadData) {
	rd.remove(chunk)
}

// abandoned removes an abandoned chunk from the transmission-order list.
func (rd *rackDetector) abandoned(chunk *chunkPayloadData) {
	rd.remove(chunk)
}

// reset clears all dynamic RACK state, unlinks any chunks in the
// transmission-order list, and resets the windowed RTT minimum while preserving
// the configured policy.
func (rd *rackDetector) reset() {
	for chunk := rd.xmitHead; chunk != nil; {
		next := chunk.rackNext
		chunk.rackPrev = nil
		chunk.rackNext = nil
		chunk.rackInList = false
		chunk = next
	}

	rd.xmitHead = nil
	rd.xmitTail = nil
	rd.currentReorderingWindow = 0
	rd.observedMinRTT = 0
	rd.newestDeliveredRTT = 0
	rd.deliveredSendTime = time.Time{}
	rd.highestDeliveredTSN = 0
	rd.hasDeliveredTSN = false
	rd.hasObservedReordering = false
	rd.keepInflatedRecoveries = 0
	rd.unconsumedRecoveries = 0

	rd.minRTTWindowed = nil
	rd.ensureMinRTTWindow()
}

// rttSample records an RTT observation from HEARTBEAT ACK or a Karn-eligible
// DATA acknowledgement into the windowed RTT minimum.
func (rd *rackDetector) rttSample(rtt time.Duration, now time.Time) {
	rd.ensureMinRTTWindow()
	rd.minRTTWindowed.Push(now, rtt)
}

// recordCompletedRecovery records that one Fast Recovery period ended (by
// reaching its exit point or by T3-rtx expiry), pending consumption at the next
// ACK pass.
func (rd *rackDetector) recordCompletedRecovery() {
	rd.unconsumedRecoveries++
}

// onAck updates delivery tracking, reordering window, and persistence after
// SACK or SHUTDOWN acknowledgement processing, then returns chunks judged lost
// by elapsed time and the latest remaining candidate's RACK timer deadline.
func (rd *rackDetector) onAck(
	now time.Time,
	newest rackDeliveredNewest,
	duplicates bool,
	recovery rackRecoveryInput,
	srttMs float64,
) ([]*chunkPayloadData, time.Time) {
	rd.ensureMinRTTWindow()

	// 1) Update highest delivered original TSN and newest delivered send time / RTT.
	rd.recordDelivery(now, newest)

	// 2) Maintain the reordering window and its persistence (RFC 8985 section 6.2 Step 4).
	rd.updateReorderingWindow(now, duplicates, recovery, srttMs)

	// 3) Judge loss and compute the next RACK timer deadline (RFC 8985 section 6.2 Step 5).
	return rd.detectLoss(now)
}

func (rd *rackDetector) recordDelivery(now time.Time, newest rackDeliveredNewest) {
	if !newest.found {
		return
	}

	if !rd.hasDeliveredTSN || sna32LT(rd.highestDeliveredTSN, newest.origTSN) {
		rd.hasDeliveredTSN = true
		rd.highestDeliveredTSN = newest.origTSN
	} else {
		// ACK of an original TSN below the high-watermark -> reordering observed.
		rd.hasObservedReordering = true
	}

	if !newest.sendTime.After(rd.deliveredSendTime) {
		return
	}

	receiptTime := newest.ackReceiptTime
	if receiptTime.IsZero() {
		receiptTime = now
	}
	rd.deliveredSendTime = newest.sendTime
	rd.newestDeliveredRTT = max(receiptTime.Sub(newest.sendTime), 0)
}

func (rd *rackDetector) updateReorderingWindow(
	now time.Time,
	duplicates bool,
	recovery rackRecoveryInput,
	srttMs float64,
) {
	if minRTT := rd.minRTTWindowed.Min(now); minRTT > 0 {
		rd.observedMinRTT = minRTT
	}

	base := rd.baseReorderingWindow()

	// Suppress during recovery if no reordering ever seen; else (re)initialize from base if zero.
	suppressed := !rd.hasObservedReordering && (recovery.inFastRecovery || recovery.t3Running)
	if suppressed {
		rd.currentReorderingWindow = 0
	} else if rd.currentReorderingWindow == 0 && base > 0 {
		rd.currentReorderingWindow = base
	}

	completedRecoveries := rd.unconsumedRecoveries
	rd.unconsumedRecoveries = 0
	rd.applyPersistence(duplicates, completedRecoveries, suppressed)

	// RFC 8985: the reordering window MUST be bounded by SRTT.
	// Check positivity in milliseconds before duration conversion so
	// sub-nanosecond positive smoothed RTT still applies the cap.
	if srttMs > 0 {
		if srttDur := time.Duration(srttMs * 1e6); rd.currentReorderingWindow > srttDur {
			rd.currentReorderingWindow = srttDur
		}
	}
}

func (rd *rackDetector) baseReorderingWindow() time.Duration {
	if rd.observedMinRTT <= 0 {
		return 0
	}

	return max(rd.observedMinRTT/4, rd.reorderingFloorDur)
}

func (rd *rackDetector) applyPersistence(duplicates bool, completedRecoveries int, suppressed bool) {
	// DSACK-style inflation using SCTP duplicate TSNs (RACK for SCTP section 3 noting SCTP
	// natively reports duplicates + RACK for SCTP section 2B policy).
	if duplicates && rd.observedMinRTT > 0 {
		rd.currentReorderingWindow += rd.baseReorderingWindow()
		// Keep the reordering window inflated for 16 completed Fast Recovery periods.
		rd.keepInflatedRecoveries = rackDSACKPersistCount

		return
	}

	if completedRecoveries <= 0 || rd.keepInflatedRecoveries <= 0 {
		return
	}

	rd.keepInflatedRecoveries = max(rd.keepInflatedRecoveries-completedRecoveries, 0)
	if rd.keepInflatedRecoveries == 0 && !suppressed && rd.observedMinRTT > 0 {
		rd.currentReorderingWindow = rd.observedMinRTT / 4
	}
}

// onTimer runs the elapsed-time loss detection pass for a due RACK timer and
// returns newly lost chunks and the next RACK timer deadline.
func (rd *rackDetector) onTimer(now time.Time) ([]*chunkPayloadData, time.Time) {
	return rd.detectLoss(now)
}

// detectLoss scans the transmission-order list for original transmissions whose
// elapsed deadline (since + newestDeliveredRTT + reorderingWindow) has passed,
// removes lost chunks from the list, and returns them along with the latest
// remaining candidate's deadline (RFC 8985 section 6.2 Step 5).
func (rd *rackDetector) detectLoss(now time.Time) ([]*chunkPayloadData, time.Time) {
	if rd.deliveredSendTime.IsZero() {
		return nil, time.Time{}
	}

	var lost []*chunkPayloadData
	var latestDeadline time.Time

	for chunk := rd.xmitHead; chunk != nil; {
		next := chunk.rackNext // save in case we remove chunk

		if chunk.acked || chunk.abandoned() {
			rd.remove(chunk)
			chunk = next

			continue
		}

		if chunk.retransmit || chunk.nSent > 1 {
			// Either already scheduled for retransmit or not an original send:
			// skip but keep in list in case it's still outstanding.
			chunk = next

			continue
		}

		// Ordered by send time. A chunk sent at or after the newest delivered
		// send time (and all later ones) is not a RACK loss candidate.
		if !chunk.since.Before(rd.deliveredSendTime) {
			break
		}

		deadline := chunk.since.Add(rd.newestDeliveredRTT + rd.currentReorderingWindow)
		if now.Before(deadline) {
			if deadline.After(latestDeadline) {
				latestDeadline = deadline
			}
			chunk = next

			continue
		}

		// Remove from xmit-time list: we no longer need RACK for this TSN.
		rd.remove(chunk)
		lost = append(lost, chunk)

		chunk = next
	}

	return lost, latestDeadline
}

// ptoDuration computes the probe timeout duration for the given SRTT (in
// milliseconds) and number of outstanding chunks, or 0 when nothing is in flight.
func (rd *rackDetector) ptoDuration(srttMs float64, flightSize int) time.Duration {
	if flightSize <= 0 {
		return 0
	}

	if srttMs <= 0 {
		return rackPTOFallbackDuration
	}

	srtt := time.Duration(srttMs * 1e6)
	extra := rackPTOExtraMultiFlight
	if flightSize == 1 {
		extra = rd.worstCaseDelAck()
	}

	return 2*srtt + extra
}

func (rd *rackDetector) insert(chunk *chunkPayloadData) {
	if chunk == nil || chunk.rackInList {
		return
	}

	if rd.xmitTail != nil {
		rd.xmitTail.rackNext = chunk
		chunk.rackPrev = rd.xmitTail
	} else {
		rd.xmitHead = chunk
	}
	rd.xmitTail = chunk
	chunk.rackInList = true
}

func (rd *rackDetector) remove(chunk *chunkPayloadData) {
	if chunk == nil || !chunk.rackInList {
		return
	}

	if prev := chunk.rackPrev; prev != nil {
		prev.rackNext = chunk.rackNext
	} else {
		rd.xmitHead = chunk.rackNext
	}

	if next := chunk.rackNext; next != nil {
		next.rackPrev = chunk.rackPrev
	} else {
		rd.xmitTail = chunk.rackPrev
	}

	chunk.rackPrev = nil
	chunk.rackNext = nil
	chunk.rackInList = false
}

func (rd *rackDetector) reorderingWindow() time.Duration {
	return rd.currentReorderingWindow
}

func (rd *rackDetector) minObservedRTT() time.Duration {
	return rd.observedMinRTT
}

func (rd *rackDetector) newestRTT() time.Duration {
	return rd.newestDeliveredRTT
}

func (rd *rackDetector) newestDeliveredSendTime() time.Time {
	return rd.deliveredSendTime
}

func (rd *rackDetector) deliveryWatermark() uint32 {
	return rd.highestDeliveredTSN
}

func (rd *rackDetector) reorderingObserved() bool {
	return rd.hasObservedReordering
}

func (rd *rackDetector) remainingInflatedRecoveries() int {
	return rd.keepInflatedRecoveries
}

func (rd *rackDetector) pendingCompletedRecoveries() int {
	return rd.unconsumedRecoveries
}

func (rd *rackDetector) minRTTWindow() time.Duration {
	if rd.minRTTWindowDur > 0 {
		return rd.minRTTWindowDur
	}

	return defaultRackMinRTTWindow
}

func (rd *rackDetector) reorderingWindowFloor() time.Duration {
	return rd.reorderingFloorDur
}

func (rd *rackDetector) worstCaseDelAck() time.Duration {
	if rd.wcDelAck > 0 {
		return rd.wcDelAck
	}

	return defaultRackWCDelAck
}

func (rd *rackDetector) transmissionOrder() []*chunkPayloadData {
	var ordered []*chunkPayloadData
	for chunk := rd.xmitHead; chunk != nil; chunk = chunk.rackNext {
		ordered = append(ordered, chunk)
	}

	return ordered
}
