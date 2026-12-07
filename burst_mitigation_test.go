// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBurstMitigation(t *testing.T) {
	const testMTU uint32 = 1200
	baseTime := time.Unix(1_700_000_000, 0)

	t.Run("zero value is inactive and defaults to 4 MTU first RTT and 2 MTU later RTT", func(t *testing.T) {
		var bm burstMitigation

		budget, active := bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		assert.False(t, active)
		assert.Zero(t, budget)

		bm.onProbeTimeout(baseTime, 100*time.Millisecond, 104)
		budget, active = bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		require.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)

		allowance := dataBurstAllowance{enabled: active, remaining: budget}
		allowed := 0
		for allowance.charge(int64(testMTU)) {
			allowed++
		}
		assert.Equal(t, 4, allowed)

		bm.onAck(100, true)
		budget, active = bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		require.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)
	})

	t.Run("begin records end TSN and finishes only when cumulative ack covers it across wrap", func(t *testing.T) {
		var bm burstMitigation

		bm.onProbeTimeout(baseTime, 100*time.Millisecond, 0xFFFFFFFE)
		bm.onAck(0xFFFFFFFD, false)
		budget, active := bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)

		bm.onAck(0xFFFFFFFE, false)
		budget, active = bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		assert.False(t, active)
		assert.Zero(t, budget)

		bm.onProbeTimeout(baseTime, 100*time.Millisecond, 0xFFFFFFFF)
		bm.onAck(0xFFFFFFFE, true)
		budget, active = bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)

		bm.onAck(0, true)
		budget, active = bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		assert.False(t, active)
		assert.Zero(t, budget)
	})

	t.Run("loss outside an episode does nothing", func(t *testing.T) {
		var bm burstMitigation

		bm.onLoss(baseTime, 100*time.Millisecond)
		bm.onLoss(baseTime.Add(time.Second), 100*time.Millisecond)

		budget, active := bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		assert.False(t, active)
		assert.Zero(t, budget)

		bm.onProbeTimeout(baseTime, 100*time.Millisecond, 10)
		budget, active = bm.allowance(baseTime, 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)
	})

	t.Run("loss during first RTT steps down to floor without changing later RTT", func(t *testing.T) {
		var bm burstMitigation

		bm.onProbeTimeout(baseTime, time.Second, 200)

		bm.onLoss(baseTime.Add(10*time.Millisecond), time.Second)
		budget, active := bm.allowance(baseTime.Add(10*time.Millisecond), time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(12*testMTU), budget)

		bm.onLoss(baseTime.Add(20*time.Millisecond), time.Second)
		budget, active = bm.allowance(baseTime.Add(20*time.Millisecond), time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)

		bm.onLoss(baseTime.Add(30*time.Millisecond), time.Second)
		budget, active = bm.allowance(baseTime.Add(30*time.Millisecond), time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)

		bm.onAck(100, true)
		budget, active = bm.allowance(baseTime.Add(30*time.Millisecond), time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)
	})

	t.Run("repeated probe timeout during active episode steps down and keeps original end TSN", func(t *testing.T) {
		var bm burstMitigation

		bm.onProbeTimeout(baseTime, time.Second, 200)
		bm.onProbeTimeout(baseTime.Add(10*time.Millisecond), time.Second, 250)

		budget, active := bm.allowance(baseTime.Add(10*time.Millisecond), time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(12*testMTU), budget)

		bm.onAck(200, true)
		budget, active = bm.allowance(baseTime.Add(10*time.Millisecond), time.Second, testMTU)
		assert.False(t, active)
		assert.Zero(t, budget)
	})

	t.Run("loss during later RTT steps down to floor without changing first RTT", func(t *testing.T) {
		var bm burstMitigation

		bm.onProbeTimeout(baseTime, 100*time.Millisecond, 200)
		bm.onAck(100, true)

		for _, wantUnits := range []int64{7, 6, 5, 5, 5} {
			bm.onLoss(baseTime, 100*time.Millisecond)
			budget, active := bm.allowance(baseTime, 100*time.Millisecond, testMTU)
			assert.True(t, active)
			assert.Equal(t, wantUnits*int64(testMTU), budget)
		}

		bm.onAck(200, true)
		bm.onProbeTimeout(baseTime.Add(time.Second), 100*time.Millisecond, 210)
		budget, active := bm.allowance(baseTime.Add(time.Second), 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)

		bm.onAck(205, true)
		budget, active = bm.allowance(baseTime.Add(time.Second), 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(5*testMTU), budget)
	})

	t.Run("allowance and loss update phase from SRTT and one-second fallback", func(t *testing.T) {
		var withSRTT burstMitigation
		withSRTT.onProbeTimeout(baseTime, 100*time.Millisecond, 200)

		budget, active := withSRTT.allowance(baseTime.Add(99*time.Millisecond), 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)

		budget, active = withSRTT.allowance(baseTime.Add(100*time.Millisecond), 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)

		var withoutSRTT burstMitigation
		withoutSRTT.onProbeTimeout(baseTime, 0, 200)

		budget, active = withoutSRTT.allowance(baseTime.Add(500*time.Millisecond), 0, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)

		budget, active = withoutSRTT.allowance(baseTime.Add(time.Second), 0, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)

		var lossAfterExpiry burstMitigation
		lossAfterExpiry.onProbeTimeout(baseTime, 100*time.Millisecond, 200)
		lossAfterExpiry.onLoss(baseTime.Add(150*time.Millisecond), 100*time.Millisecond)
		budget, active = lossAfterExpiry.allowance(baseTime.Add(150*time.Millisecond), 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(7*testMTU), budget)

		lossAfterExpiry.onAck(200, true)
		lossAfterExpiry.onProbeTimeout(baseTime.Add(time.Second), 100*time.Millisecond, 210)
		budget, active = lossAfterExpiry.allowance(baseTime.Add(time.Second), 100*time.Millisecond, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)
	})

	t.Run("ack progress leaves first RTT while non-progress keeps it", func(t *testing.T) {
		var bm burstMitigation

		bm.onProbeTimeout(baseTime, time.Second, 200)

		bm.onAck(100, false)
		budget, active := bm.allowance(baseTime, time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)

		bm.onAck(100, true)
		budget, active = bm.allowance(baseTime, time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)
	})

	t.Run("sixteen consecutive clean episodes restore default policy and additional loss resets count", func(t *testing.T) {
		var bm burstMitigation
		now := baseTime
		tsn := uint32(100)

		// Step both phases down to their floors and finish the lossy episode.
		bm.onProbeTimeout(now, time.Second, tsn)
		bm.onLoss(now, time.Second)
		bm.onLoss(now, time.Second)
		bm.onAck(tsn-1, true)
		bm.onLoss(now, time.Second)
		bm.onLoss(now, time.Second)
		bm.onLoss(now, time.Second)
		bm.onAck(tsn, true)

		// Run 15 clean episodes; learned step-downs must still apply.
		for range 15 {
			tsn += 10
			now = now.Add(time.Second)
			bm.onProbeTimeout(now, time.Second, tsn)
			bm.onAck(tsn, true)
		}

		// On the 16th episode, verify floors are still active, then suffer loss to reset the streak.
		tsn += 10
		now = now.Add(time.Second)
		bm.onProbeTimeout(now, time.Second, tsn)
		budget, active := bm.allowance(now, time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)

		bm.onAck(tsn-1, true)
		budget, active = bm.allowance(now, time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(5*testMTU), budget)

		bm.onLoss(now, time.Second)
		bm.onAck(tsn, true)

		// Run 15 more clean episodes; step-downs must still apply before the 16th finishes.
		for range 15 {
			tsn += 10
			now = now.Add(time.Second)
			bm.onProbeTimeout(now, time.Second, tsn)
			bm.onAck(tsn, true)
		}

		tsn += 10
		now = now.Add(time.Second)
		bm.onProbeTimeout(now, time.Second, tsn)
		budget, active = bm.allowance(now, time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)

		// Completing the 16th consecutive clean episode restores defaults.
		bm.onAck(tsn, true)
		budget, active = bm.allowance(now, time.Second, testMTU)
		assert.False(t, active)
		assert.Zero(t, budget)

		tsn += 10
		now = now.Add(time.Second)
		bm.onProbeTimeout(now, time.Second, tsn)
		budget, active = bm.allowance(now, time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(16*testMTU), budget)

		bm.onAck(tsn-1, true)
		budget, active = bm.allowance(now, time.Second, testMTU)
		assert.True(t, active)
		assert.Equal(t, int64(8*testMTU), budget)
	})
}
