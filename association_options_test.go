// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"context"
	"math"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func udpPiper(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()

	return createUDPConnPair()
}

func TestAssociationOptions_ApplyBothSides(t *testing.T) {
	opts := []AssociationOption{WithName("x"), WithMaxReassemblyQueueEntries(13)}

	var sCfg Config
	var cCfg Config

	for _, opt := range opts {
		assert.NoError(t, opt.applyServer(&sCfg))
		assert.NoError(t, opt.applyClient(&cCfg))
	}

	assert.Equal(t, "x", sCfg.Name)
	assert.Equal(t, "x", cCfg.Name)
	assert.Equal(t, uint32(13), sCfg.maxReassemblyQueueEntries)
	assert.Equal(t, uint32(13), cCfg.maxReassemblyQueueEntries)
}

func TestConfigComparable(t *testing.T) {
	_ = map[Config]struct{}{}
}

func TestAssociationOptions_Interleaving(t *testing.T) {
	ca, cb := udpPiper(t)
	defer func() {
		_ = ca.Close()
		_ = cb.Close()
	}()

	defaultCfg, err := resolveClientSettings(WithNetConn(ca))
	require.NoError(t, err)
	assert.True(t, defaultCfg.enableInterleaving)

	disabledCfg, err := resolveServerSettings(WithNetConn(cb), WithEnableInterleaving(false))
	require.NoError(t, err)
	assert.False(t, disabledCfg.enableInterleaving)
	assert.True(t, disabledCfg.enableInterleavingSet)
}

func TestAssociationOptions_DefaultMTU(t *testing.T) {
	ca, cb := udpPiper(t)
	defer func() {
		_ = ca.Close()
		_ = cb.Close()
	}()

	cfg, err := resolveClientSettings(WithNetConn(ca))
	require.NoError(t, err)
	assert.Equal(t, uint32(1191), cfg.MTU)

	assoc := newAssociationFromSettingsWithTSN(cfg, 1)
	defer assoc.close()
	assert.Equal(t, uint32(1191), assoc.MTU())
	assert.Equal(t, maxPayloadSizeForMTU(initialMTU, false), assoc.maxPayloadSize)
}

// TestAssociationDefaultsWithoutOptions pins the settings an association
// receives through the public constructors when the caller supplies only a
// conn and a logger.
func TestAssociationDefaultsWithoutOptions(t *testing.T) {
	aClient, aServer, err := association(t, udpPiper)
	require.NoError(t, err)
	defer func() {
		_ = aClient.Close()
		_ = aServer.Close()
	}()

	for _, side := range []struct {
		name  string
		assoc *Association
	}{
		{name: "client", assoc: aClient},
		{name: "server", assoc: aServer},
	} {
		t.Run(side.name, func(t *testing.T) {
			assoc := side.assoc

			assert.Equal(t, uint32(1191), assoc.MTU())
			assert.Equal(t, uint32(65536), assoc.MaxMessageSize())

			assoc.lock.RLock()
			maxReceiveBufferSize := assoc.maxReceiveBufferSize
			localInterleaving := assoc.localInterleaving
			newStreamScheduler := assoc.pendingQueue.newStreamScheduler
			assoc.lock.RUnlock()

			assert.Equal(t, uint32(1024*1024), maxReceiveBufferSize)
			assert.True(t, localInterleaving)
			require.NotNil(t, newStreamScheduler)
			assert.IsType(t, &weightedFairQueueingPendingQueuePolicy{}, newStreamScheduler())

			assoc.rtoMgr.mutex.RLock()
			initial, rtoMin, rtoMax := assoc.rtoMgr.rtoInitial, assoc.rtoMgr.rtoMin, assoc.rtoMgr.rtoMax
			assoc.rtoMgr.mutex.RUnlock()

			assert.InDelta(t, float64(1000), initial, 1e-9)
			assert.InDelta(t, float64(1000), rtoMin, 1e-9)
			assert.InDelta(t, float64(60000), rtoMax, 1e-9)
		})
	}
}

func TestAssociationOptions_Validation(t *testing.T) {
	t.Run("nil logger factory", func(t *testing.T) {
		var cfg Config
		err := WithLoggerFactory(nil).applyServer(&cfg)
		assert.ErrorIs(t, err, errNilLoggerFactory)
	})

	t.Run("nil net conn", func(t *testing.T) {
		var cfg Config
		err := WithNetConn(nil).applyServer(&cfg)
		assert.ErrorIs(t, err, errNilNetConn)
	})

	t.Run("mtu zero", func(t *testing.T) {
		var cfg Config
		err := WithMTU(0).applyServer(&cfg)
		assert.ErrorIs(t, err, errZeroMTUOption)
	})

	t.Run("mtu too small", func(t *testing.T) {
		minMTU := commonHeaderSize + iDataChunkHeaderSize + paddingMultiple

		var cfg Config
		err := WithMTU(minMTU - 1).applyServer(&cfg)
		require.ErrorIs(t, err, errMTUTooSmallOption)

		err = Config{MTU: minMTU - 1}.applyClient(&cfg)
		require.ErrorIs(t, err, errMTUTooSmallOption)

		err = WithMTU(minMTU).applyServer(&cfg)
		require.NoError(t, err)
		assert.Equal(t, minMTU, cfg.MTU)
	})

	t.Run("max recv buf zero", func(t *testing.T) {
		var cfg Config
		err := WithMaxReceiveBufferSize(0).applyServer(&cfg)
		assert.ErrorIs(t, err, errZeroMaxReceiveBufferOption)
	})

	t.Run("max msg size zero", func(t *testing.T) {
		var cfg Config
		err := WithMaxMessageSize(0).applyServer(&cfg)
		assert.ErrorIs(t, err, errZeroMaxMessageSize)
	})

	t.Run("rto max <= 0", func(t *testing.T) {
		var cfg Config
		err := WithRTOMax(0).applyServer(&cfg)
		assert.ErrorIs(t, err, errInvalidRTOMax)
	})

	t.Run("rto min <= 0", func(t *testing.T) {
		var cfg Config
		err := WithRTOMin(0).applyServer(&cfg)
		assert.ErrorIs(t, err, errInvalidRTOMin)
	})

	t.Run("rto initial <= 0", func(t *testing.T) {
		var cfg Config
		err := WithRTOInitial(0).applyServer(&cfg)
		assert.ErrorIs(t, err, errInvalidRTOInitial)
	})

	t.Run("snap nil arguments", func(t *testing.T) {
		var cfg Config
		err := WithSNAP(nil, nil).applyServer(&cfg)
		require.ErrorIs(t, err, errInvalidSnapToken)
		err = WithSNAP([]byte{}, []byte{}).applyServer(&cfg)
		assert.ErrorIs(t, err, errInvalidSnapToken)
	})

	t.Run("nil stream scheduler", func(t *testing.T) {
		var cfg Config
		err := WithInterleavingOptions(WithInterleavingStreamSchedulerFactory(nil)).applyServer(&cfg)
		assert.ErrorIs(t, err, errNilStreamScheduler)
	})

	t.Run("invalid stream scheduler weight", func(t *testing.T) {
		var cfg Config
		err := WithInterleavingOptions(WithInterleavingWeightedFairQueueingWeight(1, 0)).applyServer(&cfg)
		assert.ErrorIs(t, err, errInvalidStreamSchedulerWeight)
	})
}

func TestClientWithOptions_ValidatesOptionValues(t *testing.T) {
	t.Run("missing net conn", func(t *testing.T) {
		_, err := ClientWithOptions(WithName("no-net-conn"))
		assert.ErrorIs(t, err, errNilNetConn)
	})

	t.Run("invalid option value", func(t *testing.T) {
		ca, cb := udpPiper(t)
		defer func() {
			_ = ca.Close()
			_ = cb.Close()
		}()

		_, err := ClientWithOptions(WithNetConn(ca), WithMTU(0))
		assert.ErrorIs(t, err, errZeroMTUOption)
	})
}

func TestServerWithOptions_ValidatesOptionValues(t *testing.T) {
	t.Run("missing net conn", func(t *testing.T) {
		_, err := ServerWithOptions(WithName("no-net-conn"))
		assert.ErrorIs(t, err, errNilNetConn)
	})

	t.Run("invalid option value", func(t *testing.T) {
		ca, cb := udpPiper(t)
		defer func() {
			_ = ca.Close()
			_ = cb.Close()
		}()

		_, err := ServerWithOptions(WithNetConn(ca), WithRTOMax(0))
		assert.ErrorIs(t, err, errInvalidRTOMax)
	})
}

func TestAssociationOptions_ClientAndServer(t *testing.T) {
	lf := customLogger{
		expectZeroChecksum: true,
		t:                  t,
	}

	aClient, aServer, err := association(
		t,
		udpPiper,
		WithName("opt-pair"),
		WithLoggerFactory(lf),

		WithMTU(1200),
		WithMaxReceiveBufferSize(7777),
		WithMaxMessageSize(30000),
		WithMaxReassemblyQueueEntries(13),
		WithRTOMax(1000),
		WithRTOMin(400),
		WithMinCwnd(5000),
		WithFastRtxWnd(6000),
		WithCwndCAStep(7000),
		WithBlockWrite(true),
		WithEnableZeroChecksum(true),
		WithEnableInterleaving(false),
	)
	require.NoError(t, err)
	defer func() {
		_ = aClient.Close()
		_ = aServer.Close()
	}()

	_, ok := aClient.log.(customLogger)
	assert.True(t, ok, "client logger should be customLogger")
	_, ok = aServer.log.(customLogger)
	assert.True(t, ok, "server logger should be customLogger")

	assert.Equal(t, uint32(1200), aClient.MTU())
	assert.Equal(t, uint32(1200), aServer.MTU())

	assert.Equal(t, uint32(7777), aClient.maxReceiveBufferSize)
	assert.Equal(t, uint32(7777), aServer.maxReceiveBufferSize)

	assert.Equal(t, uint32(30000), aClient.MaxMessageSize())
	assert.Equal(t, uint32(30000), aServer.MaxMessageSize())

	assert.Equal(t, uint32(13), aClient.maxReassemblyQueueEntries)
	assert.Equal(t, uint32(13), aServer.maxReassemblyQueueEntries)

	assert.InDelta(t, float64(400), aClient.rtoMgr.rtoMin, 1e-9)

	assert.InDelta(t, float64(400), aServer.rtoMgr.rtoMin, 1e-9)

	assert.Equal(t, uint32(5000), aClient.CWND())
	assert.Equal(t, uint32(5000), aClient.congestionWindow.minCwnd)
	assert.Equal(t, uint32(6000), aClient.fastRtxWnd)
	assert.Equal(t, uint32(7000), aClient.congestionWindow.cwndCAStep)

	assert.True(t, aClient.recvZeroChecksum)
	assert.True(t, aServer.recvZeroChecksum)

	assert.Equal(t, maxPayloadSizeForMTU(1200, false), aClient.maxPayloadSize)
	assert.Equal(t, maxPayloadSizeForMTU(1200, false), aServer.maxPayloadSize)

	assert.Equal(t, "opt-pair", aClient.name)
	assert.Equal(t, "opt-pair", aServer.name)

	time.Sleep(10 * time.Millisecond)

	// WithBlockWrite makes a write wait while an earlier write's backlog is
	// queued. Nothing reads on the peer, whose 7,777-byte receive buffer holds a
	// third of the first write, so that backlog cannot drain and a write whose
	// deadline has passed is refused instead of admitted.
	for _, side := range []struct {
		assoc          *Association
		backlog, probe uint16
	}{
		{aClient, 1, 3},
		{aServer, 2, 4},
	} {
		backlog, err := side.assoc.OpenStream(side.backlog, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		probe, err := side.assoc.OpenStream(side.probe, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		n, err := backlog.Write(make([]byte, 3*7777))
		require.NoError(t, err)
		require.Equal(t, 3*7777, n)
		require.NoError(t, probe.SetWriteDeadline(time.Now().Add(-time.Second)))
		n, err = probe.Write([]byte("expired"))
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Zero(t, n)
	}
}

func TestRTOBoundsConfiguration(t *testing.T) {
	conn := &dumbConn{}

	t.Run("invalid WithRTOMax classes", func(t *testing.T) {
		invalidValues := []struct {
			name string
			val  float64
		}{
			{name: "NaN", val: math.NaN()},
			{name: "+Inf", val: math.Inf(1)},
			{name: "-Inf", val: math.Inf(-1)},
			{name: "negative", val: -1},
			{name: "below 1 ns", val: 1e-7},
			{name: "subnormal", val: math.SmallestNonzeroFloat64},
			{name: "at MaxInt64 ns", val: float64(math.MaxInt64) / float64(time.Millisecond)},
			{name: "beyond MaxInt64 ns", val: 1e13},
		}

		for _, tc := range invalidValues {
			t.Run(tc.name, func(t *testing.T) {
				_, err := resolveServerSettings(WithNetConn(conn), WithRTOMax(tc.val))
				assert.ErrorIs(t, err, errInvalidRTOMax)
			})
		}
	})

	t.Run("invalid WithRTOMin classes", func(t *testing.T) {
		invalidValues := []struct {
			name string
			val  float64
		}{
			{name: "+Inf", val: math.Inf(1)},
			{name: "NaN", val: math.NaN()},
			{name: "-Inf", val: math.Inf(-1)},
			{name: "negative", val: -1},
			{name: "below 1 ns", val: 1e-7},
			{name: "beyond MaxInt64 ns", val: 1e13},
		}

		for _, tc := range invalidValues {
			t.Run(tc.name, func(t *testing.T) {
				_, err := resolveServerSettings(WithNetConn(conn), WithRTOMin(tc.val))
				assert.ErrorIs(t, err, errInvalidRTOMin)
			})
		}
	})

	t.Run("invalid Config.RTOMax through options and deprecated constructors", func(t *testing.T) {
		closedServerConn := acceptDumbConn(t)
		require.NoError(t, closedServerConn.Close())

		assoc, err := Server(Config{NetConn: closedServerConn, RTOMax: -1})
		assert.Nil(t, assoc)
		require.ErrorIs(t, err, errInvalidRTOMax)

		closedClientConn := acceptDumbConn(t)
		require.NoError(t, closedClientConn.Close())

		assoc, err = Client(Config{NetConn: closedClientConn, RTOMax: math.NaN()})
		assert.Nil(t, assoc)
		require.ErrorIs(t, err, errInvalidRTOMax)

		_, err = resolveServerSettings(WithNetConn(conn), Config{RTOMax: -1})
		require.ErrorIs(t, err, errInvalidRTOMax)

		_, err = resolveClientSettings(WithNetConn(conn), Config{RTOMax: math.NaN()})
		require.ErrorIs(t, err, errInvalidRTOMax)

		_, err = GenerateOutOfBandToken(Config{RTOMax: -1})
		assert.ErrorIs(t, err, errInvalidRTOMax)
	})

	t.Run("zero Config.RTOMax after WithRTOMax keeps earlier value", func(t *testing.T) {
		for _, zero := range []float64{0, math.Copysign(0, -1)} {
			assoc, err := createServerAssociation(WithNetConn(conn), WithRTOMax(500), Config{RTOMax: zero})
			require.NoError(t, err)
			t.Cleanup(func() {
				assoc.closeAllTimers()
				close(assoc.closeWriteLoopCh)
			})

			assert.InDelta(t, float64(500), assoc.rtoMgr.rtoMax, 1e-9)

			assert.InDelta(t, float64(500), assoc.rtoMgr.rtoMin, 1e-9)

			assert.InDelta(t, float64(500), assoc.t3RTX.rtoMax, 1e-9)

		}
	})

	t.Run("explicit inverted pair rejected", func(t *testing.T) {
		cases := []struct {
			name string
			opts []ServerOption
		}{
			{
				name: "WithRTOMax then WithRTOMin",
				opts: []ServerOption{WithNetConn(conn), WithRTOMax(1000), WithRTOMin(2000)},
			},
			{
				name: "WithRTOMin then WithRTOMax",
				opts: []ServerOption{WithNetConn(conn), WithRTOMin(2000), WithRTOMax(1000)},
			},
			{
				name: "WithRTOMin then Config.RTOMax",
				opts: []ServerOption{WithNetConn(conn), WithRTOMin(2000), Config{RTOMax: 1000}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := resolveServerSettings(tc.opts...)
				assert.ErrorIs(t, err, errInvalidRTOBounds)
			})
		}

		// Option errors take precedence over the pair check.
		_, err := resolveServerSettings(WithNetConn(conn), WithRTOMax(1000), WithRTOMin(2000), WithMTU(0))
		require.ErrorIs(t, err, errZeroMTUOption)

		// Pair check takes precedence over missing NetConn.
		_, err = resolveServerSettings(WithRTOMax(1000), WithRTOMin(2000))
		assert.ErrorIs(t, err, errInvalidRTOBounds)
	})

	t.Run("equal explicit pair accepted", func(t *testing.T) {
		sCfg, err := resolveServerSettings(WithNetConn(conn), WithRTOMin(1500), WithRTOMax(1500))
		require.NoError(t, err)
		assert.InDelta(t, float64(1500), sCfg.rtoMin, 1e-9)

		assert.InDelta(t, float64(1500), sCfg.RTOMax, 1e-9)

		cCfg, err := resolveClientSettings(WithNetConn(conn), WithRTOMin(1500), WithRTOMax(1500))
		require.NoError(t, err)
		assert.InDelta(t, float64(1500), cCfg.rtoMin, 1e-9)

		assert.InDelta(t, float64(1500), cCfg.RTOMax, 1e-9)

		token, err := GenerateOutOfBandToken(WithRTOMin(1500), WithRTOMax(1500))
		require.NoError(t, err)
		assert.NotEmpty(t, token)
	})

	t.Run("explicit minimum above default maximum raises resolved maximum", func(t *testing.T) {
		assoc := createTestAssociationWithOptions(t, Config{}, WithRTOMin(100000))
		t.Cleanup(func() {
			assoc.closeAllTimers()
			close(assoc.closeWriteLoopCh)
		})

		assert.InDelta(t, float64(100000), assoc.rtoMgr.rtoMin, 1e-9)

		assert.InDelta(t, float64(100000), assoc.rtoMgr.rtoMax, 1e-9)

		assert.InDelta(t, float64(100000), assoc.t1Init.rtoMax, 1e-9)

		assert.InDelta(t, float64(100000), assoc.t1Cookie.rtoMax, 1e-9)

		assert.InDelta(t, float64(100000), assoc.t2Shutdown.rtoMax, 1e-9)

		assert.InDelta(t, float64(100000), assoc.t3RTX.rtoMax, 1e-9)

		assert.InDelta(t, float64(100000), assoc.tReconfig.rtoMax, 1e-9)
	})
}

func TestRTOInitialConfiguration(t *testing.T) {
	conn := &dumbConn{}
	restoreDefault := func(t *testing.T) {
		t.Helper()
		t.Cleanup(func() {
			require.NoError(t, SetDefaultRTOInitial(time.Second))
		})
	}

	t.Run("invalid WithRTOInitial classes rejected", func(t *testing.T) {
		invalidValues := []struct {
			name string
			val  float64
		}{
			{name: "zero", val: 0},
			{name: "negative zero", val: math.Copysign(0, -1)},
			{name: "negative", val: -1},
			{name: "NaN", val: math.NaN()},
			{name: "+Inf", val: math.Inf(1)},
			{name: "-Inf", val: math.Inf(-1)},
			{name: "below 1 ns", val: 1e-7},
			{name: "subnormal", val: math.SmallestNonzeroFloat64},
			{name: "at MaxInt64 ns", val: float64(math.MaxInt64) / float64(time.Millisecond)},
			{name: "beyond MaxInt64 ns", val: 1e13},
		}

		for _, tc := range invalidValues {
			t.Run(tc.name, func(t *testing.T) {
				_, err := resolveServerSettings(WithNetConn(conn), WithRTOInitial(tc.val))
				assert.ErrorIs(t, err, errInvalidRTOInitial)
			})
		}
	})

	t.Run("invalid Config.rtoInitial rejected", func(t *testing.T) {
		_, err := resolveServerSettings(WithNetConn(conn), Config{rtoInitial: -1})
		require.ErrorIs(t, err, errInvalidRTOInitial)

		_, err = resolveServerSettings(WithNetConn(conn), Config{rtoInitial: math.NaN()})
		assert.ErrorIs(t, err, errInvalidRTOInitial)
	})

	t.Run("WithRTOInitial overrides package default for client and server across reset", func(t *testing.T) {
		restoreDefault(t)
		require.NoError(t, SetDefaultRTOInitial(3*time.Second))

		aClient, aServer, err := association(t, udpPiper, WithRTOInitial(2000))
		require.NoError(t, err)
		defer func() {
			_ = aClient.Close()
			_ = aServer.Close()
		}()

		assert.InDelta(t, float64(2000), aClient.rtoMgr.getRTO(), 1e-9)
		assert.InDelta(t, float64(2000), aServer.rtoMgr.getRTO(), 1e-9)

		aClient.rtoMgr.setNewRTT(150)
		aServer.rtoMgr.setNewRTT(150)
		assert.InDelta(t, float64(1000), aClient.rtoMgr.getRTO(), 1e-9)
		assert.InDelta(t, float64(1000), aServer.rtoMgr.getRTO(), 1e-9)

		aClient.rtoMgr.reset()
		aServer.rtoMgr.reset()

		assert.InDelta(t, float64(2000), aClient.rtoMgr.getRTO(), 1e-9)
		assert.InDelta(t, float64(2000), aServer.rtoMgr.getRTO(), 1e-9)
	})

	t.Run("zero Config after WithRTOInitial preserves earlier value", func(t *testing.T) {
		for _, zero := range []float64{0, math.Copysign(0, -1)} {
			assoc, err := createServerAssociation(WithNetConn(conn), WithRTOInitial(2000), Config{rtoInitial: zero})
			require.NoError(t, err)
			t.Cleanup(func() {
				assoc.closeAllTimers()
				close(assoc.closeWriteLoopCh)
			})

			assert.InDelta(t, float64(2000), assoc.rtoMgr.getRTO(), 1e-9)
			assoc.rtoMgr.setNewRTT(100)
			assoc.rtoMgr.reset()
			assert.InDelta(t, float64(2000), assoc.rtoMgr.getRTO(), 1e-9)
		}
	})

	t.Run("SNAP association uses package default and WithRTOInitial override", func(t *testing.T) {
		restoreDefault(t)
		require.NoError(t, SetDefaultRTOInitial(3*time.Second))

		localInit, err := GenerateOutOfBandToken()
		require.NoError(t, err)
		remoteInit, err := GenerateOutOfBandToken()
		require.NoError(t, err)

		ca, cb := udpPiper(t)
		t.Cleanup(func() {
			_ = ca.Close()
			_ = cb.Close()
		})

		assocDefault, err := ClientContext(context.Background(), WithNetConn(ca), WithSNAP(localInit, remoteInit))
		require.NoError(t, err)
		t.Cleanup(func() { _ = assocDefault.Close() })
		assert.InDelta(t, float64(3000), assocDefault.rtoMgr.getRTO(), 1e-9)

		assocOverride, err := ClientContext(
			context.Background(),
			WithNetConn(cb),
			WithSNAP(remoteInit, localInit),
			WithRTOInitial(2000),
		)
		require.NoError(t, err)
		t.Cleanup(func() { _ = assocOverride.Close() })
		assert.InDelta(t, float64(2000), assocOverride.rtoMgr.getRTO(), 1e-9)
	})

	t.Run("concurrent SetDefaultRTOInitial and association creation is race-free", func(t *testing.T) {
		restoreDefault(t)

		allowed := map[float64]struct{}{
			1500: {},
			2500: {},
			3000: {},
		}
		require.NoError(t, SetDefaultRTOInitial(1500*time.Millisecond))

		const (
			writers    = 4
			readers    = 4
			iterations = 40
		)
		durations := []time.Duration{
			1500 * time.Millisecond,
			2500 * time.Millisecond,
			3000 * time.Millisecond,
		}

		var wg sync.WaitGroup
		for w := range writers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := range iterations {
					assert.NoError(t, SetDefaultRTOInitial(durations[(id+i)%len(durations)]))
				}
			}(w)
		}

		for range readers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range iterations {
					assoc, err := createServerAssociation(WithNetConn(conn))
					if !assert.NoError(t, err) {
						return
					}
					got := assoc.rtoMgr.getRTO()
					assoc.closeAllTimers()
					close(assoc.closeWriteLoopCh)
					_, ok := allowed[got]
					assert.Truef(t, ok, "unexpected initial RTO %v", got)
				}
			}()
		}

		wg.Wait()
	})
}

// mergeTestConn is a distinguishable placeholder conn; it is never read or written.
type mergeTestConn struct {
	net.Conn
	id int
}

// TestConfigAsOptionMergeRules pins how a Config used as an option merges into
// the accumulated settings in both roles. Every field of Config must be listed
// in rules, so a new field cannot be added without declaring how it merges.
func TestConfigAsOptionMergeRules(t *testing.T) {
	const (
		nonzeroWins     = "nonzero-wins"
		overwrite       = "unconditional overwrite"
		overwriteClone  = "unconditional overwrite, cloned"
		flagGuarded     = "flag-guarded"
		snapClientOnly  = "client-only unconditional overwrite"
		roleServer      = "server"
		roleClient      = "client"
		validLaterMTU   = uint32(1300)
		invalidSmallMTU = uint32(1)
	)

	rules := map[string]string{
		"LoggerFactory":             nonzeroWins,
		"Name":                      nonzeroWins,
		"NetConn":                   nonzeroWins,
		"BlockWrite":                overwrite,
		"EnableZeroChecksum":        overwrite,
		"MTU":                       nonzeroWins,
		"MaxReceiveBufferSize":      nonzeroWins,
		"MaxMessageSize":            nonzeroWins,
		"RTOMax":                    nonzeroWins,
		"MinCwnd":                   nonzeroWins,
		"FastRtxWnd":                nonzeroWins,
		"CwndCAStep":                nonzeroWins,
		"rack":                      overwrite,
		"interleaving":              overwriteClone,
		"maxReassemblyQueueEntries": nonzeroWins,
		"rtoMin":                    nonzeroWins,
		"rtoInitial":                nonzeroWins,
		"snapConfig":                snapClientOnly,
		"enableInterleaving":        flagGuarded,
		"enableInterleavingSet":     flagGuarded,
	}

	configType := reflect.TypeFor[Config]()
	fieldNames := make(map[string]bool, configType.NumField())
	for field := range configType.Fields() {
		fieldNames[field.Name] = true
		_, ok := rules[field.Name]
		assert.Truef(t, ok, "Config field %s has no declared merge rule", field.Name)
	}
	for name := range rules {
		assert.Truef(t, fieldNames[name], "merge rule declared for unknown Config field %s", name)
	}

	// accumulated is a fully set accumulator; later is a fully set Config whose
	// every field differs from it. The accumulator holds the interleaving flag in
	// its post-default state (enabled, not explicitly set), so both an
	// unconditional overwrite of enableInterleaving and a dropped copy of
	// enableInterleavingSet change the result.
	accumulated := func() Config {
		return Config{
			LoggerFactory:             logging.NewDefaultLoggerFactory(),
			Name:                      "accumulated",
			NetConn:                   &mergeTestConn{id: 1},
			BlockWrite:                true,
			EnableZeroChecksum:        true,
			MTU:                       1200,
			MaxReceiveBufferSize:      1001,
			MaxMessageSize:            1002,
			RTOMax:                    5000,
			MinCwnd:                   1003,
			FastRtxWnd:                1004,
			CwndCAStep:                1005,
			rack:                      rackSettings{rackMinRTTWnd: newWindowedMin(time.Second), rackReoWndFloor: 1, rackWCDelAck: 2},
			interleaving:              &interleavingSettings{wfqWeights: map[uint16]uint16{1: 1}},
			maxReassemblyQueueEntries: 1006,
			rtoMin:                    100,
			rtoInitial:                300,
			snapConfig:                &snapConfig{localInit: []byte{1}, remoteInit: []byte{2}},
			enableInterleaving:        true,
			enableInterleavingSet:     false,
		}
	}
	// explicitlyDisabled is the accumulator after an option explicitly disabled
	// interleaving, so a zero Config that cleared the set flag would let the
	// second default pass re-enable it.
	explicitlyDisabled := func() Config {
		cfg := accumulated()
		cfg.enableInterleaving = false
		cfg.enableInterleavingSet = true

		return cfg
	}
	later := Config{
		LoggerFactory:             logging.NewDefaultLoggerFactory(),
		Name:                      "later",
		NetConn:                   &mergeTestConn{id: 2},
		BlockWrite:                false,
		EnableZeroChecksum:        false,
		MTU:                       validLaterMTU,
		MaxReceiveBufferSize:      2001,
		MaxMessageSize:            2002,
		RTOMax:                    6000,
		MinCwnd:                   2003,
		FastRtxWnd:                2004,
		CwndCAStep:                2005,
		rack:                      rackSettings{rackMinRTTWnd: newWindowedMin(2 * time.Second), rackReoWndFloor: 3, rackWCDelAck: 4},
		interleaving:              &interleavingSettings{wfqWeights: map[uint16]uint16{2: 2}},
		maxReassemblyQueueEntries: 2006,
		rtoMin:                    200,
		rtoInitial:                400,
		snapConfig:                &snapConfig{localInit: []byte{3}, remoteInit: []byte{4}},
		enableInterleaving:        false,
		enableInterleavingSet:     true,
	}

	apply := func(role string, option Config, cfg *Config) error {
		if role == roleServer {
			return option.applyServer(cfg)
		}

		return option.applyClient(cfg)
	}

	// expectField returns the value a field must hold after option merged over
	// before, or ok=false when the rule leaves the field to a dedicated check.
	expectField := func(role, name string, before, option Config) (reflect.Value, bool) {
		beforeValue := reflect.ValueOf(before).FieldByName(name)
		optionValue := reflect.ValueOf(option).FieldByName(name)
		switch rules[name] {
		case nonzeroWins:
			if optionValue.IsZero() {
				return beforeValue, true
			}

			return optionValue, true
		case overwrite:
			return optionValue, true
		case flagGuarded:
			if option.enableInterleavingSet {
				return optionValue, true
			}

			return beforeValue, true
		case snapClientOnly:
			if role == roleClient {
				return optionValue, true
			}

			return beforeValue, true
		default:
			return reflect.Value{}, false
		}
	}

	for _, role := range []string{roleServer, roleClient} {
		for _, tc := range []struct {
			name   string
			before Config
			option Config
		}{
			{name: "zero Config", before: accumulated(), option: Config{}},
			{name: "fully set Config", before: accumulated(), option: later},
			{name: "zero Config over explicitly disabled interleaving", before: explicitlyDisabled(), option: Config{}},
		} {
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				before := tc.before
				got := before
				require.NoError(t, apply(role, tc.option, &got))

				gotValue := reflect.ValueOf(got)
				for name := range rules {
					want, ok := expectField(role, name, before, tc.option)
					if !ok {
						continue
					}
					assert.Truef(t, gotValue.FieldByName(name).Equal(want), "field %s (%s)", name, rules[name])
				}

				require.NotNil(t, got.interleaving)
				assert.NotSame(t, before.interleaving, got.interleaving)
				if tc.option.interleaving == nil {
					assert.Equal(t, &interleavingSettings{}, got.interleaving, "nil interleaving becomes empty settings")
				} else {
					assert.NotSame(t, tc.option.interleaving, got.interleaving, "interleaving settings are cloned")
					assert.Equal(t, tc.option.interleaving, got.interleaving)
					got.interleaving.wfqWeights[9] = 9
					assert.NotContains(t, tc.option.interleaving.wfqWeights, uint16(9), "cloned weights are independent")
				}
			})
		}

		t.Run(role+"/first failing check", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				option Config
				want   error
			}{
				{
					name:   "MTU before RTO bounds",
					option: Config{MTU: invalidSmallMTU, RTOMax: -1, rtoMin: -1, rtoInitial: -1},
					want:   errMTUTooSmallOption,
				},
				{
					name:   "RTOMax before rtoMin",
					option: Config{MTU: validLaterMTU, RTOMax: -1, rtoMin: -1, rtoInitial: -1},
					want:   errInvalidRTOMax,
				},
				{
					name:   "rtoMin before rtoInitial",
					option: Config{MTU: validLaterMTU, RTOMax: 6000, rtoMin: -1, rtoInitial: -1},
					want:   errInvalidRTOMin,
				},
				{
					name:   "rtoInitial last",
					option: Config{MTU: validLaterMTU, RTOMax: 6000, rtoMin: 200, rtoInitial: -1},
					want:   errInvalidRTOInitial,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					option := tc.option
					option.snapConfig = later.snapConfig
					got := accumulated()
					before := got.snapConfig
					require.ErrorIs(t, apply(role, option, &got), tc.want)
					assert.Same(t, before, got.snapConfig, "SNAP tokens are not copied when the merge fails")
				})
			}
		})
	}

	t.Run("pipeline restores the default scheduler after a zero Config", func(t *testing.T) {
		conn := struct{ net.Conn }{}
		cfg, err := resolveServerSettings(
			WithNetConn(conn),
			WithBlockWrite(true),
			WithInterleavingOptions(WithInterleavingRoundRobinScheduler()),
			Config{},
		)
		require.NoError(t, err)
		assert.False(t, cfg.BlockWrite)
		require.NotNil(t, cfg.interleaving)
		require.NotNil(t, cfg.interleaving.newStreamScheduler)
		assert.IsType(t, &weightedFairQueueingPendingQueuePolicy{}, cfg.interleaving.newStreamScheduler())
	})

	t.Run("SNAP tokens through both role callers", func(t *testing.T) {
		conn := struct{ net.Conn }{}
		local, remote := []byte{5}, []byte{6}

		sCfg, err := resolveServerSettings(WithNetConn(conn), WithSNAP(local, remote), Config{})
		require.NoError(t, err)
		require.NotNil(t, sCfg.snapConfig, "a server Config option never clears the SNAP tokens")
		assert.Equal(t, local, sCfg.snapConfig.localInit)

		cCfg, err := resolveClientSettings(WithNetConn(conn), WithSNAP(local, remote), Config{})
		require.NoError(t, err)
		assert.Nil(t, cCfg.snapConfig, "a client Config option overwrites the SNAP tokens even when nil")

		cCfg, err = resolveClientSettings(WithNetConn(conn), Config{snapConfig: &snapConfig{localInit: local, remoteInit: remote}})
		require.NoError(t, err)
		require.NotNil(t, cCfg.snapConfig)
		assert.Equal(t, remote, cCfg.snapConfig.remoteInit)
	})
}

// TestResolvedSettings pins what the pipeline guarantees about its result in
// each role: every setting the association constructor reads without a
// fallback is filled, RTO.Initial is the option's value or the package default
// at resolution, an omitted RTO bound stays omitted for newRTOManager to
// resolve, and only the token role resolves without a conn.
func TestResolvedSettings(t *testing.T) {
	t.Cleanup(func() {
		require.NoError(t, SetDefaultRTOInitial(time.Second))
	})
	require.NoError(t, SetDefaultRTOInitial(2500*time.Millisecond))

	roles := []struct {
		name        string
		requireConn bool
		resolve     func(opts ...AssociationOption) (*associationSettings, error)
	}{
		{
			name:        "server",
			requireConn: true,
			resolve: func(opts ...AssociationOption) (*associationSettings, error) {
				serverOpts := make([]ServerOption, 0, len(opts))
				for _, opt := range opts {
					serverOpts = append(serverOpts, opt)
				}

				return resolveServerSettings(serverOpts...)
			},
		},
		{
			name:        "client",
			requireConn: true,
			resolve: func(opts ...AssociationOption) (*associationSettings, error) {
				clientOpts := make([]ClientOption, 0, len(opts))
				for _, opt := range opts {
					clientOpts = append(clientOpts, opt)
				}

				return resolveClientSettings(clientOpts...)
			},
		},
		{
			name: "token",
			resolve: func(opts ...AssociationOption) (*associationSettings, error) {
				clientOpts := make([]ClientOption, 0, len(opts))
				for _, opt := range opts {
					clientOpts = append(clientOpts, opt)
				}

				return resolveSettings(tokenSettingsRole, clientOpts, ClientOption.applyClient)
			},
		},
	}

	conn := WithNetConn(struct{ net.Conn }{})

	for _, role := range roles {
		t.Run(role.name, func(t *testing.T) {
			settings, err := role.resolve(conn)
			require.NoError(t, err)

			assert.NotNil(t, settings.LoggerFactory)
			assert.NotNil(t, settings.NetConn)
			assert.Equal(t, uint32(1191), settings.MTU)
			require.NoError(t, validateMTU(settings.MTU))
			assert.Equal(t, uint32(1024*1024), settings.MaxReceiveBufferSize)
			assert.Equal(t, uint32(65536), settings.MaxMessageSize)
			require.NotNil(t, settings.interleaving)
			require.NotNil(t, settings.interleaving.newStreamScheduler)
			assert.IsType(t, &weightedFairQueueingPendingQueuePolicy{}, settings.interleaving.newStreamScheduler())
			assert.True(t, settings.enableInterleaving)
			assert.InDelta(t, float64(2500), settings.rtoInitial, 1e-9, "omitted RTO.Initial is the package default")
			assert.Zero(t, settings.rtoMin, "omitted RTO bounds stay omitted")
			assert.Zero(t, settings.RTOMax, "omitted RTO bounds stay omitted")

			settings, err = role.resolve(conn, WithRTOInitial(2000), WithEnableInterleaving(false))
			require.NoError(t, err)
			assert.InDelta(t, float64(2000), settings.rtoInitial, 1e-9, "WithRTOInitial wins over the package default")
			assert.False(t, settings.enableInterleaving)

			settings, err = role.resolve()
			if role.requireConn {
				require.ErrorIs(t, err, errNilNetConn)
				assert.Nil(t, settings)

				return
			}
			require.NoError(t, err)
			assert.Nil(t, settings.NetConn, "the token role resolves without a conn")
			assert.InDelta(t, float64(2500), settings.rtoInitial, 1e-9)
		})
	}
}

// TestSettingsPipelineOrder pins the stage and error order of settings
// resolution through each role's caller: nil options are skipped, option
// errors win in option order, then the RTO pair check, then the role's
// NetConn requirement, which the out-of-band token role does not have.
func TestSettingsPipelineOrder(t *testing.T) {
	conn := WithNetConn(struct{ net.Conn }{})

	rows := []struct {
		name   string
		opts   []AssociationOption
		server error
		client error
		token  error
	}{
		{
			name: "nil option skipped",
			opts: []AssociationOption{nil, conn, nil},
		},
		{
			name:   "several failing options, first in option order",
			opts:   []AssociationOption{conn, WithMTU(0), WithRTOMax(0)},
			server: errZeroMTUOption,
			client: errZeroMTUOption,
			token:  errZeroMTUOption,
		},
		{
			name:   "several failing options, reversed",
			opts:   []AssociationOption{conn, WithRTOMax(0), WithMTU(0)},
			server: errInvalidRTOMax,
			client: errInvalidRTOMax,
			token:  errInvalidRTOMax,
		},
		{
			name:   "failing option with an inverted pair",
			opts:   []AssociationOption{conn, WithRTOMax(1000), WithRTOMin(2000), WithMTU(0)},
			server: errZeroMTUOption,
			client: errZeroMTUOption,
			token:  errZeroMTUOption,
		},
		{
			name:   "inverted pair with no NetConn",
			opts:   []AssociationOption{WithRTOMax(1000), WithRTOMin(2000)},
			server: errInvalidRTOBounds,
			client: errInvalidRTOBounds,
			token:  errInvalidRTOBounds,
		},
		{
			name:   "no NetConn",
			opts:   []AssociationOption{WithName("no-conn")},
			server: errNilNetConn,
			client: errNilNetConn,
		},
	}

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			serverOpts := make([]ServerOption, 0, len(row.opts))
			clientOpts := make([]ClientOption, 0, len(row.opts))
			for _, opt := range row.opts {
				if opt == nil {
					serverOpts = append(serverOpts, nil)
					clientOpts = append(clientOpts, nil)

					continue
				}
				serverOpts = append(serverOpts, opt)
				clientOpts = append(clientOpts, opt)
			}

			sCfg, err := resolveServerSettings(serverOpts...)
			if row.server == nil {
				require.NoError(t, err)
				assert.NotNil(t, sCfg)
			} else {
				require.ErrorIs(t, err, row.server)
				assert.Nil(t, sCfg)
			}

			cCfg, err := resolveClientSettings(clientOpts...)
			if row.client == nil {
				require.NoError(t, err)
				assert.NotNil(t, cCfg)
			} else {
				require.ErrorIs(t, err, row.client)
				assert.Nil(t, cCfg)
			}

			token, err := GenerateOutOfBandToken(clientOpts...)
			if row.token == nil {
				require.NoError(t, err)
				assert.NotEmpty(t, token)
			} else {
				require.ErrorIs(t, err, row.token)
				assert.Nil(t, token)
			}
		})
	}
}
