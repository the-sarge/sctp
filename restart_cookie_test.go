// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type partialErrorReader struct {
	prefix []byte
	err    error
}

func (r *partialErrorReader) Read(p []byte) (int, error) {
	n := copy(p, r.prefix)

	return n, r.err
}

func signRestartCookieRaw(
	t *testing.T,
	key []byte,
	header restartCookieHeader,
	peerInitRaw []byte,
) []byte {
	t.Helper()

	raw, err := binary.Append(nil, binary.BigEndian, header)
	require.NoError(t, err)
	raw = append(raw, peerInitRaw...)

	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(raw)

	return mac.Sum(raw)
}

func TestRestartCookieSealer(t *testing.T) {
	issuedAt := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	candidate := restartCandidate{
		localTieTag: 0x11111111,
		peerTieTag:  0x22222222,
		localTag:    0x33333333,
		localTSN:    4242,
	}
	peerInit := &chunkInitCommon{
		initiateTag:                    0x44444444,
		advertisedReceiverWindowCredit: 8192,
		numOutboundStreams:             12,
		numInboundStreams:              16,
		initialTSN:                     900,
	}

	t.Run("fresh round trip and key reuse", func(t *testing.T) {
		var sealer restartCookieSealer

		first, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)
		require.NotEmpty(t, first)

		secondCandidate := candidate
		secondCandidate.localTag = 0x55555555
		second, err := sealer.seal(secondCandidate, peerInit, issuedAt.Add(time.Second))
		require.NoError(t, err)
		require.NotEmpty(t, second)

		opened, authentic := sealer.open(first, issuedAt.Add(30*time.Second))
		require.True(t, authentic)
		assert.True(t, opened.fresh)
		assert.Zero(t, opened.staleness)
		assert.Equal(t, candidate, opened.candidate)
		assert.Equal(t, peerInit.initiateTag, opened.peerInit.initiateTag)
		assert.Equal(t, peerInit.advertisedReceiverWindowCredit, opened.peerInit.advertisedReceiverWindowCredit)
		assert.Equal(t, peerInit.numOutboundStreams, opened.peerInit.numOutboundStreams)
		assert.Equal(t, peerInit.numInboundStreams, opened.peerInit.numInboundStreams)
		assert.Equal(t, peerInit.initialTSN, opened.peerInit.initialTSN)

		openedSecond, authentic := sealer.open(second, issuedAt.Add(30*time.Second))
		require.True(t, authentic)
		assert.True(t, openedSecond.fresh)
		assert.Equal(t, secondCandidate, openedSecond.candidate)
	})

	t.Run("fresh at exact lifetime", func(t *testing.T) {
		var sealer restartCookieSealer
		cookie, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		opened, authentic := sealer.open(cookie, issuedAt.Add(restartCookieLifetime))
		require.True(t, authentic)
		assert.True(t, opened.fresh)
		assert.Zero(t, opened.staleness)
	})

	t.Run("expired by under one microsecond", func(t *testing.T) {
		var sealer restartCookieSealer
		cookie, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		opened, authentic := sealer.open(cookie, issuedAt.Add(restartCookieLifetime+500*time.Nanosecond))
		require.True(t, authentic)
		assert.False(t, opened.fresh)
		assert.Zero(t, opened.staleness)
	})

	t.Run("expired by 1.5s", func(t *testing.T) {
		var sealer restartCookieSealer
		cookie, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		opened, authentic := sealer.open(cookie, issuedAt.Add(restartCookieLifetime+1500*time.Millisecond))
		require.True(t, authentic)
		assert.False(t, opened.fresh)
		assert.Equal(t, uint32(1_500_000), opened.staleness)
	})

	t.Run("expired clamps at MaxUint32 microseconds", func(t *testing.T) {
		var sealer restartCookieSealer
		cookie, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		overMax := restartCookieLifetime + time.Duration(math.MaxUint32)*time.Microsecond + time.Second
		opened, authentic := sealer.open(cookie, issuedAt.Add(overMax))
		require.True(t, authentic)
		assert.False(t, opened.fresh)
		assert.Equal(t, uint32(math.MaxUint32), opened.staleness)
	})

	t.Run("future-dated", func(t *testing.T) {
		var sealer restartCookieSealer
		cookie, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		opened, authentic := sealer.open(cookie, issuedAt.Add(-time.Nanosecond))
		require.True(t, authentic)
		assert.False(t, opened.fresh)
		assert.Zero(t, opened.staleness)
	})

	t.Run("authentic MAC with undecodable peer INIT", func(t *testing.T) {
		var sealer restartCookieSealer
		_, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		badPeerInit, err := peerInit.marshal()
		require.NoError(t, err)
		// 1-byte non-zero trailer fails chunkInitCommon.unmarshal.
		badPeerInit = append(badPeerInit, 0x01)
		cookie := signRestartCookieRaw(t, sealer.key, restartCookieHeader{
			IssuedAt:    issuedAt.UnixNano(),
			LocalTieTag: candidate.localTieTag,
			PeerTieTag:  candidate.peerTieTag,
			LocalTag:    candidate.localTag,
			LocalTSN:    candidate.localTSN,
		}, badPeerInit)

		_, authentic := sealer.open(cookie, issuedAt)
		assert.False(t, authentic)
	})

	t.Run("MAC mismatch", func(t *testing.T) {
		var sealer restartCookieSealer
		cookie, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		for _, idx := range []int{0, binary.Size(restartCookieHeader{}), len(cookie) - 1} {
			tampered := append([]byte(nil), cookie...)
			tampered[idx] ^= 0x01
			_, authentic := sealer.open(tampered, issuedAt)
			assert.False(t, authentic)
		}
	})

	t.Run("too short", func(t *testing.T) {
		var sealer restartCookieSealer
		_, err := sealer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		minLen := binary.Size(restartCookieHeader{}) + initChunkMinLength + sha256.Size
		_, authentic := sealer.open(nil, issuedAt)
		assert.False(t, authentic)

		_, authentic = sealer.open(make([]byte, minLen-1), issuedAt)
		assert.False(t, authentic)
	})

	t.Run("no key", func(t *testing.T) {
		peerInitRaw, err := peerInit.marshal()
		require.NoError(t, err)
		// Sign with an empty key so rejection proves the missing-key guard rather
		// than collateral MAC mismatch against a different non-empty key.
		emptyKeyCookie := signRestartCookieRaw(t, nil, restartCookieHeader{
			IssuedAt:    issuedAt.UnixNano(),
			LocalTieTag: candidate.localTieTag,
			PeerTieTag:  candidate.peerTieTag,
			LocalTag:    candidate.localTag,
			LocalTSN:    candidate.localTSN,
		}, peerInitRaw)

		var zeroSealer restartCookieSealer
		_, authentic := zeroSealer.open(emptyKeyCookie, issuedAt)
		assert.False(t, authentic)
	})

	t.Run("key read failure leaves no key", func(t *testing.T) {
		origReader := rand.Reader
		t.Cleanup(func() { rand.Reader = origReader })

		sentinelErr := errors.New("entropy unavailable") //nolint:err113
		rand.Reader = &partialErrorReader{prefix: []byte{1, 2, 3, 4}, err: sentinelErr}

		var sealer restartCookieSealer
		cookie, err := sealer.seal(candidate, peerInit, issuedAt)
		require.ErrorIs(t, err, sentinelErr)
		assert.Nil(t, cookie)
		assert.Nil(t, sealer.key)

		peerInitRaw, marshalErr := peerInit.marshal()
		require.NoError(t, marshalErr)
		emptyKeyCookie := signRestartCookieRaw(t, nil, restartCookieHeader{
			IssuedAt:    issuedAt.UnixNano(),
			LocalTieTag: candidate.localTieTag,
			PeerTieTag:  candidate.peerTieTag,
			LocalTag:    candidate.localTag,
			LocalTSN:    candidate.localTSN,
		}, peerInitRaw)
		_, authentic := sealer.open(emptyKeyCookie, issuedAt)
		assert.False(t, authentic)
	})

	t.Run("wrong key", func(t *testing.T) {
		var issuer, other restartCookieSealer
		cookie, err := issuer.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)
		_, err = other.seal(candidate, peerInit, issuedAt)
		require.NoError(t, err)

		_, authentic := other.open(cookie, issuedAt)
		assert.False(t, authentic)
	})
}
