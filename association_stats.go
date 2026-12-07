// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"sync/atomic"
)

type associationStats struct {
	nPacketsReceived atomic.Uint64
	nPacketsSent     atomic.Uint64
	nDATAs           atomic.Uint64
	nSACKsReceived   atomic.Uint64
	nSACKsSent       atomic.Uint64
	nT3Timeouts      atomic.Uint64
	nAckTimeouts     atomic.Uint64
	nFastRetrans     atomic.Uint64
}

func (s *associationStats) incPacketsReceived() {
	s.nPacketsReceived.Add(1)
}

func (s *associationStats) getNumPacketsReceived() uint64 {
	return s.nPacketsReceived.Load()
}

func (s *associationStats) incPacketsSent() {
	s.nPacketsSent.Add(1)
}

func (s *associationStats) getNumPacketsSent() uint64 {
	return s.nPacketsSent.Load()
}

func (s *associationStats) incDATAs() {
	s.nDATAs.Add(1)
}

func (s *associationStats) getNumDATAs() uint64 {
	return s.nDATAs.Load()
}

func (s *associationStats) incSACKsReceived() {
	s.nSACKsReceived.Add(1)
}

func (s *associationStats) getNumSACKsReceived() uint64 {
	return s.nSACKsReceived.Load()
}

func (s *associationStats) incSACKsSent() {
	s.nSACKsSent.Add(1)
}

func (s *associationStats) getNumSACKsSent() uint64 {
	return s.nSACKsSent.Load()
}

func (s *associationStats) incT3Timeouts() {
	s.nT3Timeouts.Add(1)
}

func (s *associationStats) getNumT3Timeouts() uint64 {
	return s.nT3Timeouts.Load()
}

func (s *associationStats) incAckTimeouts() {
	s.nAckTimeouts.Add(1)
}

func (s *associationStats) getNumAckTimeouts() uint64 {
	return s.nAckTimeouts.Load()
}

func (s *associationStats) incFastRetrans() {
	s.nFastRetrans.Add(1)
}

func (s *associationStats) getNumFastRetrans() uint64 {
	return s.nFastRetrans.Load()
}

func (s *associationStats) reset() {
	s.nPacketsReceived.Store(0)
	s.nPacketsSent.Store(0)
	s.nDATAs.Store(0)
	s.nSACKsReceived.Store(0)
	s.nSACKsSent.Store(0)
	s.nT3Timeouts.Store(0)
	s.nAckTimeouts.Store(0)
	s.nFastRetrans.Store(0)
}
