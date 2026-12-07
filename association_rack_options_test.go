// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRACKOptions_Validation(t *testing.T) {
	t.Run("min rtt wnd <= 0", func(t *testing.T) {
		var cfg Config
		err := WithRACKOptions(WithRackMinRTTWnd(0)).applyServer(&cfg)
		require.Error(t, err)
		assert.ErrorIs(t, err, errInvalidRackMinRTTWnd)
	})

	t.Run("reo wnd floor < 0", func(t *testing.T) {
		var cfg Config
		err := WithRACKOptions(WithRackReoWndFloor(-1 * time.Millisecond)).applyServer(&cfg)
		require.Error(t, err)
		assert.ErrorIs(t, err, errInvalidRackReoWndFloor)
	})

	t.Run("wc del ack <= 0", func(t *testing.T) {
		var cfg Config
		err := WithRACKOptions(WithRackWCDelAck(0)).applyServer(&cfg)
		require.Error(t, err)
		assert.ErrorIs(t, err, errInvalidRackWcDelAck)
	})
}

func TestRACKOptions_AtomicApply_NoPartialMutationOnError(t *testing.T) {
	var cfg Config
	cfg.rack.rackWCDelAck = 123 * time.Millisecond

	err := WithRACKOptions(
		WithRackWCDelAck(50*time.Millisecond),
		WithRackWCDelAck(0), // invalid
	).applyServer(&cfg)

	require.Error(t, err)
	assert.Equal(t, 123*time.Millisecond, cfg.rack.rackWCDelAck)
}

func TestRACKOptions_ApplyToConfig(t *testing.T) {
	var cfg Config

	err := WithRACKOptions(WithRackMinRTTWnd(10*time.Second), WithRackReoWndFloor(2*time.Millisecond), WithRackWCDelAck(50*time.Millisecond)).applyServer(&cfg)
	require.NoError(t, err)

	assert.NotNil(t, cfg.rack.rackMinRTTWnd)
	assert.Equal(t, 2*time.Millisecond, cfg.rack.rackReoWndFloor)
	assert.Equal(t, 50*time.Millisecond, cfg.rack.rackWCDelAck)
}

func TestRACKOptions_EndToEnd_DefaultsAndOverrides(t *testing.T) {
	t.Run("defaults when not configured", func(t *testing.T) {
		aClient, aServer, err := association(t, udpPiper)
		require.NoError(t, err)
		defer func() {
			_ = aClient.Close()
			_ = aServer.Close()
		}()

		assert.Equal(t, 30*time.Second, aClient.rackDetector.minRTTWindow())
		assert.Equal(t, 30*time.Second, aServer.rackDetector.minRTTWindow())

		assert.Equal(t, time.Duration(0), aClient.rackDetector.reorderingWindowFloor())
		assert.Equal(t, time.Duration(0), aServer.rackDetector.reorderingWindowFloor())

		assert.Equal(t, 200*time.Millisecond, aClient.rackDetector.worstCaseDelAck())
		assert.Equal(t, 200*time.Millisecond, aServer.rackDetector.worstCaseDelAck())
	})

	t.Run("overrides when configured", func(t *testing.T) {
		aClient, aServer, err := association(t, udpPiper, WithRACKOptions(WithRackMinRTTWnd(5*time.Second), WithRackReoWndFloor(3*time.Millisecond), WithRackWCDelAck(75*time.Millisecond)))
		require.NoError(t, err)
		defer func() {
			_ = aClient.Close()
			_ = aServer.Close()
		}()

		assert.Equal(t, 5*time.Second, aClient.rackDetector.minRTTWindow())
		assert.Equal(t, 5*time.Second, aServer.rackDetector.minRTTWindow())

		assert.Equal(t, 3*time.Millisecond, aClient.rackDetector.reorderingWindowFloor())
		assert.Equal(t, 3*time.Millisecond, aServer.rackDetector.reorderingWindowFloor())

		assert.Equal(t, 75*time.Millisecond, aClient.rackDetector.worstCaseDelAck())
		assert.Equal(t, 75*time.Millisecond, aServer.rackDetector.worstCaseDelAck())
	})
}
