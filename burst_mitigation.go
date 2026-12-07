// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "time"

const (
	// Adaptive burst mitigation uses quarter-MTU units.
	// 1 MTU == 4 units, 0.25 MTU == 1 unit.
	tlrUnitsPerMTU = 4

	// Default burst limits in quarter-MTU units.
	burstDefaultFirstRTTUnits = 16 // 4.0 MTU
	burstDefaultLaterRTTUnits = 8  // 2.0 MTU

	// Minimum burst limits in quarter-MTU units.
	burstMinFirstRTTUnits = 8 // 2.0 MTU
	burstMinLaterRTTUnits = 5 // 1.25 MTU

	// Step-down reductions per additional loss in quarter-MTU units.
	burstStepDownFirstRTTUnits = 4 // reduce by 1.0 MTU
	burstStepDownLaterRTTUnits = 1 // reduce by 0.25 MTU

	burstMaxFirstRTTReduction = burstDefaultFirstRTTUnits - burstMinFirstRTTUnits
	burstMaxLaterRTTReduction = burstDefaultLaterRTTUnits - burstMinLaterRTTUnits

	burstCleanEpisodesResetThreshold = 16
	burstFallbackFirstRTTDuration    = time.Second
)

// burstMitigation owns the tail-loss recovery episode and its learned burst
// policy. The zero value represents no active episode and the default burst
// policy (4.0 MTU in the first recovery RTT, 2.0 MTU in later RTTs).
type burstMitigation struct {
	active            bool
	firstRTT          bool
	hadAdditionalLoss bool
	endTSN            uint32
	startTime         time.Time

	firstRTTReduction int64 // quarter-MTU units below burstDefaultFirstRTTUnits
	laterRTTReduction int64 // quarter-MTU units below burstDefaultLaterRTTUnits
	cleanEpisodes     uint32
}

func firstRTTDuration(srtt time.Duration) time.Duration {
	if srtt > 0 {
		return srtt
	}

	return burstFallbackFirstRTTDuration
}

func (bm *burstMitigation) updatePhase(now time.Time, srtt time.Duration) {
	if !bm.active || !bm.firstRTT || bm.startTime.IsZero() {
		return
	}

	if now.Sub(bm.startTime) >= firstRTTDuration(srtt) {
		bm.firstRTT = false
	}
}

// onProbeTimeout begins a tail-loss recovery episode ending at lastAssigned, or
// records additional loss when an episode is already active.
func (bm *burstMitigation) onProbeTimeout(now time.Time, srtt time.Duration, lastAssigned uint32) {
	if bm.active {
		bm.onLoss(now, srtt)

		return
	}

	bm.active = true
	bm.firstRTT = true
	bm.hadAdditionalLoss = false
	bm.startTime = now
	bm.endTSN = lastAssigned
}

// onLoss updates the phase and steps the current phase's burst allowance down
// to its floor. It does nothing outside an active episode.
func (bm *burstMitigation) onLoss(now time.Time, srtt time.Duration) {
	if !bm.active {
		return
	}

	bm.updatePhase(now, srtt)
	bm.hadAdditionalLoss = true
	bm.cleanEpisodes = 0

	if bm.firstRTT {
		bm.firstRTTReduction = min(bm.firstRTTReduction+burstStepDownFirstRTTUnits, burstMaxFirstRTTReduction)
	} else {
		bm.laterRTTReduction = min(bm.laterRTTReduction+burstStepDownLaterRTTUnits, burstMaxLaterRTTReduction)
	}
}

// onAck leaves the first recovery RTT on acknowledgement progress and finishes
// the episode once cumAck covers the episode's end TSN, restoring the default
// policy after sixteen consecutive clean episodes.
func (bm *burstMitigation) onAck(cumAck uint32, progressed bool) {
	if !bm.active {
		return
	}

	if bm.firstRTT && progressed {
		bm.firstRTT = false
	}

	if sna32GTE(cumAck, bm.endTSN) {
		if !bm.hadAdditionalLoss {
			bm.cleanEpisodes++
			if bm.cleanEpisodes >= burstCleanEpisodesResetThreshold {
				bm.firstRTTReduction = 0
				bm.laterRTTReduction = 0
				bm.cleanEpisodes = 0
			}
		} else {
			bm.cleanEpisodes = 0
		}

		bm.active = false
		bm.firstRTT = false
		bm.hadAdditionalLoss = false
		bm.endTSN = 0
		bm.startTime = time.Time{}
	}
}

// allowance updates the recovery phase and returns the scaled burst budget
// (wire bytes multiplied by tlrUnitsPerMTU) and whether an episode is active.
func (bm *burstMitigation) allowance(now time.Time, srtt time.Duration, mtu uint32) (int64, bool) {
	if !bm.active {
		return 0, false
	}

	bm.updatePhase(now, srtt)

	units := burstDefaultLaterRTTUnits - bm.laterRTTReduction
	if bm.firstRTT {
		units = burstDefaultFirstRTTUnits - bm.firstRTTReduction
	}

	return units * int64(mtu), true
}
