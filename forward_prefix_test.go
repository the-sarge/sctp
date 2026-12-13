// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"math"
	"testing"

	"github.com/pion/logging"
	"github.com/stretchr/testify/require"
)

func TestForwardPrefixWrap(t *testing.T) {
	const cum = math.MaxUint32 - 1
	for _, format := range []struct {
		name        string
		interleaved bool
		one, two    int64
	}{
		{"classic", false, 12, 16},
		{"interleaved", true, 16, 24},
	} {
		t.Run(format.name, func(t *testing.T) {
			a := createTestAssociation(t, Config{NetConn: &dumbConn{}, LoggerFactory: logging.NewDefaultLoggerFactory()})
			a.useIForwardTSN = format.interleaved
			a.outboundTSNLedger.reset(math.MaxUint32)
			// A, A, B, A. The second A wraps both the TSN and the stream sequence.
			for _, data := range []*chunkPayloadData{
				{streamIdentifier: 1, streamSequenceNumber: math.MaxUint16, messageIdentifier: math.MaxUint32},
				{streamIdentifier: 1},
				{streamIdentifier: 2, streamSequenceNumber: 7, messageIdentifier: 7},
				{streamIdentifier: 1, streamSequenceNumber: 1, messageIdentifier: 1},
			} {
				data.iData = format.interleaved
				a.outboundTSNLedger.assign(data)
			}

			for _, test := range []struct {
				name   string
				target uint32
				budget int64
				point  uint32
				size   int64
			}{
				{"no advance", cum, format.two, cum, 0},
				{"first entry too large", 2, format.one - 1, cum, 0},
				{"stop before B", 2, format.two - 1, 0, format.one},
				{"exact fit", 2, format.two, 2, format.two},
				{"missing tail", 3, format.two, 2, format.two},
			} {
				t.Run(test.name, func(t *testing.T) {
					limit, charge := a.forwardLimit(test.target, test.budget)
					notice, point, size := a.forwardPrefix(test.target, test.budget)
					require.Equal(t, test.point, limit)
					require.Equal(t, test.point, point)
					require.Equal(t, test.size, size)
					require.Equal(t, size, charge)
					if size == 0 {
						require.Nil(t, notice)
						return
					}
					raw, err := notice.marshal()
					require.NoError(t, err)
					require.Len(t, raw, int(size))
					if format.interleaved {
						var decoded chunkIForwardTSN
						require.NoError(t, decoded.unmarshal(raw))
						require.Equal(t, point, decoded.newCumulativeTSN)
						want := []chunkIForwardTSNStream{{identifier: 1}}
						if point == 2 {
							want[0].messageIdentifier = 1
							want = append(want, chunkIForwardTSNStream{identifier: 2, messageIdentifier: 7})
						}
						require.ElementsMatch(t, want, decoded.streams)
					} else {
						var decoded chunkForwardTSN
						require.NoError(t, decoded.unmarshal(raw))
						require.Equal(t, point, decoded.newCumulativeTSN)
						want := []chunkForwardTSNStream{{identifier: 1}}
						if point == 2 {
							want[0].sequence = 1
							want = append(want, chunkForwardTSNStream{identifier: 2, sequence: 7})
						}
						require.ElementsMatch(t, want, decoded.streams)
					}
				})
			}
		})
	}
}

func TestForwardPrefixWireLimit(t *testing.T) {
	// 8190 distinct entries and the fixed fields fit in 65528 bytes.
	// One more entry would require 65536, beyond the chunk length field.
	a := createTestAssociation(t, Config{NetConn: &dumbConn{}, LoggerFactory: logging.NewDefaultLoggerFactory()})
	a.useIForwardTSN = true
	a.outboundTSNLedger.reset(1)
	for id := uint16(1); id <= 8191; id++ {
		a.outboundTSNLedger.assign(&chunkPayloadData{iData: true, streamIdentifier: id})
	}
	limit, charge := a.forwardLimit(8191, 65536)
	notice, point, size := a.forwardPrefix(8191, 65536)
	require.EqualValues(t, 8190, limit)
	require.Equal(t, limit, point)
	require.EqualValues(t, 65528, charge)
	require.Equal(t, charge, size)
	raw, err := notice.marshal()
	require.NoError(t, err)
	require.Len(t, raw, 65528)
	var decoded chunkIForwardTSN
	require.NoError(t, decoded.unmarshal(raw))
	require.Equal(t, point, decoded.newCumulativeTSN)
	require.Len(t, decoded.streams, 8190)
}
