// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"context"
	"math"
	"net"
	"sync"
	"testing"
	"time"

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

	defaultCfg, err := buildClientConfig(WithNetConn(ca))
	require.NoError(t, err)
	assert.True(t, defaultCfg.enableInterleaving)

	disabledCfg, err := buildServerConfig(WithNetConn(cb), WithEnableInterleaving(false))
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

	cfg, err := buildClientConfig(WithNetConn(ca))
	require.NoError(t, err)
	assert.Equal(t, uint32(1191), cfg.MTU)

	assoc := createAssociationFromConfigWithTsn(cfg, 1)
	defer assoc.close()
	assert.Equal(t, uint32(1191), assoc.MTU())
	assert.Equal(t, maxPayloadSizeForMTU(initialMTU, false), assoc.maxPayloadSize)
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

	assert.True(t, aClient.blockWrite)
	assert.True(t, aServer.blockWrite)

	assert.True(t, aClient.recvZeroChecksum)
	assert.True(t, aServer.recvZeroChecksum)

	assert.Equal(t, maxPayloadSizeForMTU(1200, false), aClient.maxPayloadSize)
	assert.Equal(t, maxPayloadSizeForMTU(1200, false), aServer.maxPayloadSize)

	assert.Equal(t, "opt-pair", aClient.name)
	assert.Equal(t, "opt-pair", aServer.name)

	time.Sleep(10 * time.Millisecond)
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
				_, err := buildServerConfig(WithNetConn(conn), WithRTOMax(tc.val))
				require.ErrorIs(t, err, errInvalidRTOMax)

				_, err = buildClientConfig(WithNetConn(conn), WithRTOMax(tc.val))
				require.ErrorIs(t, err, errInvalidRTOMax)

				_, err = GenerateOutOfBandToken(WithRTOMax(tc.val))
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
				_, err := buildServerConfig(WithNetConn(conn), WithRTOMin(tc.val))
				require.ErrorIs(t, err, errInvalidRTOMin)

				_, err = buildClientConfig(WithNetConn(conn), WithRTOMin(tc.val))
				require.ErrorIs(t, err, errInvalidRTOMin)

				_, err = GenerateOutOfBandToken(WithRTOMin(tc.val))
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

		_, err = buildServerConfig(WithNetConn(conn), Config{RTOMax: -1})
		require.ErrorIs(t, err, errInvalidRTOMax)

		_, err = buildClientConfig(WithNetConn(conn), Config{RTOMax: math.NaN()})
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
			name       string
			serverOpts []ServerOption
			clientOpts []ClientOption
		}{
			{
				name:       "WithRTOMax then WithRTOMin",
				serverOpts: []ServerOption{WithNetConn(conn), WithRTOMax(1000), WithRTOMin(2000)},
				clientOpts: []ClientOption{WithNetConn(conn), WithRTOMax(1000), WithRTOMin(2000)},
			},
			{
				name:       "WithRTOMin then WithRTOMax",
				serverOpts: []ServerOption{WithNetConn(conn), WithRTOMin(2000), WithRTOMax(1000)},
				clientOpts: []ClientOption{WithNetConn(conn), WithRTOMin(2000), WithRTOMax(1000)},
			},
			{
				name:       "WithRTOMin then Config.RTOMax",
				serverOpts: []ServerOption{WithNetConn(conn), WithRTOMin(2000), Config{RTOMax: 1000}},
				clientOpts: []ClientOption{WithNetConn(conn), WithRTOMin(2000), Config{RTOMax: 1000}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := buildServerConfig(tc.serverOpts...)
				require.ErrorIs(t, err, errInvalidRTOBounds)

				_, err = buildClientConfig(tc.clientOpts...)
				assert.ErrorIs(t, err, errInvalidRTOBounds)
			})
		}

		_, err := GenerateOutOfBandToken(WithRTOMax(1000), WithRTOMin(2000))
		require.ErrorIs(t, err, errInvalidRTOBounds)

		// Option errors take precedence over the pair check.
		_, err = buildServerConfig(WithNetConn(conn), WithRTOMax(1000), WithRTOMin(2000), WithMTU(0))
		require.ErrorIs(t, err, errZeroMTUOption)

		// Pair check takes precedence over missing NetConn.
		_, err = buildServerConfig(WithRTOMax(1000), WithRTOMin(2000))
		assert.ErrorIs(t, err, errInvalidRTOBounds)
	})

	t.Run("equal explicit pair accepted", func(t *testing.T) {
		sCfg, err := buildServerConfig(WithNetConn(conn), WithRTOMin(1500), WithRTOMax(1500))
		require.NoError(t, err)
		assert.InDelta(t, float64(1500), sCfg.rtoMin, 1e-9)

		assert.InDelta(t, float64(1500), sCfg.RTOMax, 1e-9)

		cCfg, err := buildClientConfig(WithNetConn(conn), WithRTOMin(1500), WithRTOMax(1500))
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

	t.Run("invalid WithRTOInitial classes rejected on all entrypoints", func(t *testing.T) {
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
				_, err := buildServerConfig(WithNetConn(conn), WithRTOInitial(tc.val))
				require.ErrorIs(t, err, errInvalidRTOInitial)

				_, err = buildClientConfig(WithNetConn(conn), WithRTOInitial(tc.val))
				require.ErrorIs(t, err, errInvalidRTOInitial)

				_, err = ServerWithOptions(WithNetConn(conn), WithRTOInitial(tc.val))
				require.ErrorIs(t, err, errInvalidRTOInitial)

				_, err = ClientWithOptions(WithNetConn(conn), WithRTOInitial(tc.val))
				require.ErrorIs(t, err, errInvalidRTOInitial)

				_, err = GenerateOutOfBandToken(WithRTOInitial(tc.val))
				assert.ErrorIs(t, err, errInvalidRTOInitial)
			})
		}
	})

	t.Run("invalid Config.rtoInitial rejected on all entrypoints", func(t *testing.T) {
		_, err := buildServerConfig(WithNetConn(conn), Config{rtoInitial: -1})
		require.ErrorIs(t, err, errInvalidRTOInitial)

		_, err = buildClientConfig(WithNetConn(conn), Config{rtoInitial: math.NaN()})
		require.ErrorIs(t, err, errInvalidRTOInitial)

		_, err = GenerateOutOfBandToken(Config{rtoInitial: -1})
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
