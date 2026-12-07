// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "sync/atomic"

// congestionWindow owns the congestion window, slow-start threshold,
// partial_bytes_acked, and Fast Recovery state for one association.
// All mutating methods and non-window accessors must be called under the
// association lock; window is safe to read without the lock.
type congestionWindow struct {
	cwnd              uint32 // accessed atomically for lock-free window reads
	ssthresh          uint32
	partialBytesAcked uint32
	fastRecovery      bool
	fastRecoveryExit  uint32
	minCwnd           uint32
	cwndCAStep        uint32
}

func initialCongestionWindow(mtu uint32) uint32 {
	return min(4*mtu, max(2*mtu, 4380))
}

func newCongestionWindow(minCwnd, cwndCAStep, initialWindow uint32) congestionWindow {
	return congestionWindow{
		cwnd:       max(initialWindow, minCwnd),
		minCwnd:    minCwnd,
		cwndCAStep: cwndCAStep,
	}
}

func (c *congestionWindow) setWindow(cwnd uint32) {
	atomic.StoreUint32(&c.cwnd, max(cwnd, c.minCwnd))
}

// reset restores the initial congestion window (floored by minCwnd), sets the
// slow-start threshold to peerReceiveCredit, zeroes partial_bytes_acked, and
// leaves Fast Recovery.
func (c *congestionWindow) reset(mtu, peerReceiveCredit uint32) {
	c.setWindow(initialCongestionWindow(mtu))
	c.ssthresh = peerReceiveCredit
	c.partialBytesAcked = 0
	c.fastRecovery = false
	c.fastRecoveryExit = 0
}

// onAckAdvanced handles an acknowledgement that advanced the cumulative TSN ack
// point. It first ends Fast Recovery when the exit point lies in
// (prevCumAck, newCumAck] in serial arithmetic, then applies slow-start or
// congestion-avoidance growth, and reports whether Fast Recovery ended.
func (c *congestionWindow) onAckAdvanced(
	prevCumAck, newCumAck, bytesAcked, mtu uint32,
	backlogPending bool,
) bool {
	ended := false
	if c.fastRecovery &&
		sna32LT(prevCumAck, c.fastRecoveryExit) &&
		sna32LTE(c.fastRecoveryExit, newCumAck) {
		c.fastRecovery = false
		c.fastRecoveryExit = 0
		ended = true
	}

	cwnd := c.window()
	if cwnd <= c.ssthresh {
		// RFC 4960, sec 7.2.1. Slow-Start
		if !c.fastRecovery && backlogPending {
			c.setWindow(cwnd + min(bytesAcked, cwnd))
		}

		return ended
	}

	// RFC 4960, sec 7.2.2. Congestion Avoidance
	c.partialBytesAcked += bytesAcked
	if c.partialBytesAcked >= cwnd && backlogPending {
		c.partialBytesAcked -= cwnd
		step := max(mtu, c.cwndCAStep)
		c.setWindow(cwnd + step)
	}

	return ended
}

// onLoss enters Fast Recovery with exitPoint and cuts ssthresh and cwnd once.
// When Fast Recovery is already active, it makes no change and returns false.
func (c *congestionWindow) onLoss(exitPoint, mtu uint32) bool {
	if c.fastRecovery {
		return false
	}

	c.fastRecovery = true
	c.fastRecoveryExit = exitPoint
	c.ssthresh = max(c.window()/2, 4*mtu)
	c.setWindow(c.ssthresh)
	c.partialBytesAcked = 0

	return true
}

// onRTO applies the RFC 9260 section 7.2.3 timeout rules, unconditionally
// resetting partial_bytes_acked, and reports whether it ended Fast Recovery.
func (c *congestionWindow) onRTO(mtu uint32) bool {
	c.ssthresh = max(c.window()/2, 4*mtu)
	c.setWindow(mtu)
	c.partialBytesAcked = 0

	if !c.fastRecovery {
		return false
	}

	c.fastRecovery = false
	c.fastRecoveryExit = 0

	return true
}

// window returns the current congestion window. It is safe to call without
// holding the association lock.
func (c *congestionWindow) window() uint32 {
	return atomic.LoadUint32(&c.cwnd)
}

func (c *congestionWindow) slowStartThreshold() uint32 {
	return c.ssthresh
}

func (c *congestionWindow) inFastRecovery() bool {
	return c.fastRecovery
}

func (c *congestionWindow) exitPoint() uint32 {
	return c.fastRecoveryExit
}
