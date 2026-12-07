// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"net"

	"github.com/pion/logging"
)

// ServerOption configures a Server.
type ServerOption interface {
	applyServer(*Config) error
}

// ClientOption configures a Client.
type ClientOption interface {
	applyClient(*Config) error
}

// AssociationOption applies to both client and server.
type AssociationOption interface {
	ServerOption
	ClientOption
}

// sharedOption wraps an apply function that works for both client and server.
type sharedOption func(*Config) error

func (o sharedOption) applyServer(c *Config) error { return o(c) }
func (o sharedOption) applyClient(c *Config) error { return o(c) }

// WithLoggerFactory sets the logger factory for the association.
func WithLoggerFactory(loggerFactory logging.LoggerFactory) AssociationOption {
	return sharedOption(func(c *Config) error {
		if loggerFactory == nil {
			return errNilLoggerFactory // add if you don't already have it
		}
		c.LoggerFactory = loggerFactory

		return nil
	})
}

// WithName sets the name of the association.
func WithName(name string) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.Name = name

		return nil
	})
}

// WithNetConn sets the net.Conn used by the association.
func WithNetConn(conn net.Conn) AssociationOption {
	return sharedOption(func(c *Config) error {
		if conn == nil {
			return errNilNetConn
		}
		c.NetConn = conn

		return nil
	})
}

// WithBlockWrite sets whether the association should use blocking writes.
// By default this is false.
func WithBlockWrite(b bool) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.BlockWrite = b

		return nil
	})
}

// WithEnableZeroChecksum sets whether the association should accept zero as a valid checksum.
// By default this is false.
func WithEnableZeroChecksum(b bool) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.EnableZeroChecksum = b

		return nil
	})
}

// WithEnableInterleaving sets whether the association should negotiate message interleaving.
// By default this is true.
func WithEnableInterleaving(b bool) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.enableInterleaving = b
		c.enableInterleavingSet = true

		return nil
	})
}

// WithMTU sets the MTU size for the association.
// By default this is 1191.
func WithMTU(size uint32) AssociationOption {
	return sharedOption(func(c *Config) error {
		if err := validateMTU(size); err != nil {
			return err
		}
		c.MTU = size

		return nil
	})
}

// Congestion control options //

// WithMaxReceiveBufferSize sets the maximum receive buffer size for the association.
// By default this is 1024 * 1024 = 1048576.
func WithMaxReceiveBufferSize(size uint32) AssociationOption {
	return sharedOption(func(c *Config) error {
		if size == 0 {
			return errZeroMaxReceiveBufferOption
		}
		c.MaxReceiveBufferSize = size

		return nil
	})
}

// WithMaxMessageSize sets the maximum message size for the association.
// By default this is 65536.
func WithMaxMessageSize(size uint32) AssociationOption {
	return sharedOption(func(c *Config) error {
		if size == 0 {
			return errZeroMaxMessageSize
		}
		c.MaxMessageSize = size

		return nil
	})
}

// WithMaxReassemblyQueueEntries caps the number of DATA entries and I-DATA MIDs queued per stream.
// A value of 0 disables the cap. By default this cap is disabled.
func WithMaxReassemblyQueueEntries(maxEntries uint32) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.maxReassemblyQueueEntries = maxEntries

		return nil
	})
}

// WithRTOMax sets the max retransmission timeout in ms for the association.
// The value must be finite and representable as a positive time.Duration
// (at least 1 ns and below 2^63 ns). When the minimum is omitted, it resolves
// to min(1000 ms, rtoMax); an explicit minimum above rtoMax is rejected.
func WithRTOMax(rtoMax float64) AssociationOption {
	return sharedOption(func(c *Config) error {
		if !isValidRTOBound(rtoMax) {
			return errInvalidRTOMax
		}
		c.RTOMax = rtoMax

		return nil
	})
}

// WithRTOMin sets the min retransmission timeout in ms for the association.
// The value must be finite and representable as a positive time.Duration
// (at least 1 ns and below 2^63 ns). RFC 9260 recommends 1000 ms, the default;
// WebRTC stacks commonly use lower values (libwebrtc's dcsctp defaults to 400 ms).
// When the maximum is omitted, it resolves to max(60000 ms, rtoMin); an explicit
// maximum below rtoMin is rejected.
func WithRTOMin(rtoMin float64) AssociationOption {
	return sharedOption(func(c *Config) error {
		if !isValidRTOBound(rtoMin) {
			return errInvalidRTOMin
		}
		c.rtoMin = rtoMin

		return nil
	})
}

// WithRTOInitial sets the initial retransmission timeout in ms for the association,
// overriding the package-level default (1000 ms unless changed via SetDefaultRTOInitial).
// The value must be finite and representable as a positive time.Duration
// (at least 1 ns and below 2^63 ns).
//
// Each association records its RTO.Initial at creation and restores that value
// on peer restart. RTO.Initial applies wherever the starting RTO applies,
// including the T1-init and T1-cookie handshake timers, so a higher value also
// slows retransmission of a lost INIT. A value above RTO.Max is not rejected;
// each retransmission timer caps armed timeouts at RTO.Max.
func WithRTOInitial(rtoInitial float64) AssociationOption {
	return sharedOption(func(c *Config) error {
		if !isValidRTOBound(rtoInitial) {
			return errInvalidRTOInitial
		}
		c.rtoInitial = rtoInitial

		return nil
	})
}

// WithMinCwnd sets the minimum congestion window for the association.
func WithMinCwnd(minCwnd uint32) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.MinCwnd = minCwnd

		return nil
	})
}

// WithFastRtxWnd sets the fast retransmission window for the association.
func WithFastRtxWnd(fastRtxWnd uint32) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.FastRtxWnd = fastRtxWnd

		return nil
	})
}

// WithCwndCAStep sets the congestion window congestion avoidance step for the association.
func WithCwndCAStep(cwndCAStep uint32) AssociationOption {
	return sharedOption(func(c *Config) error {
		c.CwndCAStep = cwndCAStep

		return nil
	})
}

// WithSNAP enables SNAP, https://datatracker.ietf.org/doc/draft-hancke-tsvwg-snap/.
func WithSNAP(localSctpInit []byte, remoteSctpInit []byte) AssociationOption {
	return sharedOption(func(c *Config) error {
		if len(localSctpInit) == 0 || len(remoteSctpInit) == 0 {
			return errInvalidSnapToken
		}
		c.snapConfig = &snapConfig{
			localInit:  localSctpInit,
			remoteInit: remoteSctpInit,
		}

		return nil
	})
}
