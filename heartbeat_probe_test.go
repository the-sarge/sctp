// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func gatherHeartbeat(t *testing.T, a *Association) ([]byte, []byte) {
	t.Helper()
	out, _ := a.gatherOutbound()
	require.Len(t, out, 1)
	var p packet
	require.NoError(t, p.unmarshal(true, out[0]))
	require.Len(t, p.chunks, 1)
	require.IsType(t, &chunkHeartbeat{}, p.chunks[0])
	hb := p.chunks[0].(*chunkHeartbeat)
	require.Len(t, hb.params, 1)
	info := hb.params[0].(*paramHeartbeatInfo).heartbeatInformation
	require.Len(t, info, 8)
	return out[0], info
}

func heartbeatPeers(t *testing.T) (*Association, *Association) {
	t.Helper()
	local, remote := defaultTestPeer(), defaultTestPeer()
	local.initiateTag = 0x11111111
	side := func(me, peer testPeer) *Association {
		return newEstablishedTestAssociation(t, testAssociationSetup{
			options:     []AssociationOption{WithRTOMin(100)},
			hasLocalTag: true, localTag: me.initiateTag, hasLocalTSN: true, localTSN: me.initialTSN,
		}, peer)
	}
	return side(local, remote), side(remote, local)
}

func TestHeartbeatProbeSameTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := heartbeatPeers(t)
		sample := func(delay time.Duration) {
			t.Helper()
			a.ActiveHeartbeat()
			raw, _ := gatherHeartbeat(t, a)
			require.NoError(t, b.handleInbound(raw))
			reply, _ := b.gatherOutbound()
			require.Len(t, reply, 1)
			time.Sleep(delay)
			require.NoError(t, a.handleInbound(reply[0]))
			require.Equal(t, time.Nanosecond, a.rackDetector.minRTTWindowed.Min(time.Now()))
		}
		sample(0)
		require.InDelta(t, 0.000001, a.SRTT(), 1e-12)
		sample(100 * time.Millisecond)
		// The first measurement initialized SRTT, so the second has weight 1/8.
		require.InDelta(t, 12.500000875, a.SRTT(), 1e-9)
		sample(0)
	})
}

func TestHeartbeatProbeRoundTrip(t *testing.T) {
	for _, mode := range []string{"explicit", "idle"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := heartbeatPeers(t)
				if mode == "explicit" {
					a.ActiveHeartbeat()
				} else {
					a.startPTOTimer(time.Millisecond)
					time.Sleep(time.Millisecond)
					synctest.Wait()
				}
				// Queueing delay must not inflate the sample.
				time.Sleep(10 * time.Millisecond)
				raw, info := gatherHeartbeat(t, a)
				require.NoError(t, b.handleInbound(raw))
				reply, _ := b.gatherOutbound()
				require.Len(t, reply, 1)
				require.Len(t, reply[0], 28)
				require.Equal(t, byte(ctHeartbeatAck), reply[0][12])
				require.Equal(t, info, reply[0][20:])
				time.Sleep(100 * time.Millisecond)
				require.NoError(t, a.handleInbound(reply[0]))
				require.InDelta(t, 100, a.SRTT(), 1e-9)
				// With the floor lowered, a second 100 ms sample gives 250 instead of 300.
				require.InDelta(t, 300, a.rtoMgr.getRTO(), 1e-9)
				require.Equal(t, 100*time.Millisecond, a.rackDetector.minRTTWindowed.Min(time.Now()))
				time.Sleep(50 * time.Millisecond)
				require.NoError(t, a.handleInbound(reply[0]))
				require.InDelta(t, 100, a.SRTT(), 1e-9, "duplicate must not resample")
				// Only the original observation has expired at this point.
				time.Sleep(a.rackDetector.minRTTWindow() - 25*time.Millisecond)
				require.Zero(t, a.rackDetector.minRTTWindowed.Min(time.Now()))
			})
		})
	}
}

func heartbeatReply(t *testing.T, a *Association, info []byte) []byte {
	t.Helper()
	ack := &chunkHeartbeatAck{params: []param{&paramHeartbeatInfo{heartbeatInformation: info}}}
	raw, err := peerPacket(a, []chunk{ack}).marshal(true)
	require.NoError(t, err)
	return raw
}

func TestHeartbeatProbeEligibility(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTimerTestAssociation(t, Config{})
		ignore := func(info []byte) {
			t.Helper()
			require.NoError(t, a.handleInbound(heartbeatReply(t, a, info)))
			require.Zero(t, a.SRTT())
			require.Zero(t, a.rackDetector.minRTTWindowed.Min(time.Now()))
		}
		ignore([]byte("unasked!"))
		a.ActiveHeartbeat()
		_, older := gatherHeartbeat(t, a)
		a.ActiveHeartbeat()
		_, latest := gatherHeartbeat(t, a)
		require.NotEqual(t, older, latest, "same-clock probes need distinct identities")
		time.Sleep(20 * time.Millisecond)
		ignore(older)
		ignore(latest[:7])
		mismatch := append([]byte(nil), latest...)
		mismatch[0] ^= 1
		ignore(mismatch)
		// The aligned parameter ends before these extra bytes inside the chunk.
		oversized := append(heartbeatReply(t, a, latest), 0, 0, 0, 0)
		oversized[15] = 20
		require.NoError(t, a.handleInbound(withPacketChecksum(oversized)))
		require.Zero(t, a.SRTT())
		// Queueing another probe must not supersede the last serialized one.
		a.ActiveHeartbeat()
		time.Sleep(30 * time.Millisecond)
		require.NoError(t, a.handleInbound(heartbeatReply(t, a, latest)))
		require.InDelta(t, 50, a.SRTT(), 1e-9)
	})
}

func TestHeartbeatProbeRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTimerTestAssociation(t, Config{})
		a.ActiveHeartbeat()
		_, old := gatherHeartbeat(t, a)
		delayed := heartbeatReply(t, a, old)
		func() {
			a.lock.Lock()
			defer a.lock.Unlock()
			ack, cookie := issueRestartCookie(t, a, restartTestInit(0x33333333))
			echoRestartCookiePacket(a, ack.initiateTag, cookie)
			require.Equal(t, uint64(1), a.restartGeneration)
		}()
		time.Sleep(10 * time.Millisecond)
		require.NoError(t, a.handleInbound(delayed))
		// Use current headers too, so verification-tag filtering cannot mask a stale probe.
		require.NoError(t, a.handleInbound(heartbeatReply(t, a, old)))
		require.Zero(t, a.SRTT())
		a.ActiveHeartbeat()
		_, fresh := gatherHeartbeat(t, a)
		require.NotEqual(t, old, fresh)
		time.Sleep(25 * time.Millisecond)
		require.NoError(t, a.handleInbound(heartbeatReply(t, a, fresh)))
		require.InDelta(t, 25, a.SRTT(), 1e-9)
	})
}

func TestHeartbeatProbeClosing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTimerTestAssociation(t, Config{})
		a.ActiveHeartbeat()
		_, info := gatherHeartbeat(t, a)
		a.setState(shutdownPending)
		time.Sleep(10 * time.Millisecond)
		require.NoError(t, a.handleInbound(heartbeatReply(t, a, info)))
		require.Zero(t, a.SRTT())
	})
}

func TestHeartbeatProbeQueuedBeforeShutdown(t *testing.T) {
	for _, direction := range []string{"local", "peer"} {
		t.Run(direction, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := newTimerTestAssociation(t, Config{})
				a.ActiveHeartbeat()
				if direction == "local" {
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					require.ErrorIs(t, a.Shutdown(ctx), context.Canceled)
					requireGatheredChunkTypes(t, a, []chunkType{ctShutdown})
				} else {
					raw, err := peerPacket(a, []chunk{&chunkShutdown{cumulativeTSNAck: a.outboundTSNLedger.cumulativeTSN()}}).marshal(true)
					require.NoError(t, err)
					require.NoError(t, a.handleInbound(raw))
					requireGatheredChunkTypes(t, a, []chunkType{ctShutdownAck})
				}
			})
		})
	}
}
