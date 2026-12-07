// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"time"
)

const restartCookieLifetime = time.Minute

// restartCandidate carries the tie-tags and proposed local parameters for a peer restart.
// https://www.rfc-editor.org/rfc/rfc9260.html#section-5.2.2
// https://www.rfc-editor.org/rfc/rfc9260.html#section-5.2.4
type restartCandidate struct {
	localTieTag, peerTieTag uint32
	localTag, localTSN      uint32
}

// restartCookieHeader precedes the peer's wire-format INIT in an authenticated restart cookie.
type restartCookieHeader struct {
	IssuedAt                int64
	LocalTieTag, PeerTieTag uint32
	LocalTag, LocalTSN      uint32
}

// openedRestartCookie holds the verified contents and freshness of an authentic restart cookie.
type openedRestartCookie struct {
	candidate restartCandidate
	peerInit  chunkInitCommon
	fresh     bool
	staleness uint32
}

// restartCookieSealer owns the authentication key, wire layout, MAC, and lifetime
// arithmetic for restart cookies. Its zero value holds no key and creates one on
// first seal. Callers must serialize access under the association lock.
type restartCookieSealer struct {
	key []byte
}

func (s *restartCookieSealer) seal(
	candidate restartCandidate,
	peerInit *chunkInitCommon,
	now time.Time,
) ([]byte, error) {
	header := restartCookieHeader{
		IssuedAt:    now.UnixNano(),
		LocalTieTag: candidate.localTieTag,
		PeerTieTag:  candidate.peerTieTag,
		LocalTag:    candidate.localTag,
		LocalTSN:    candidate.localTSN,
	}
	raw, err := binary.Append(nil, binary.BigEndian, header)
	if err != nil {
		return nil, err
	}
	peerInitBytes, err := peerInit.marshal()
	if err != nil {
		return nil, err
	}
	raw = append(raw, peerInitBytes...)

	if len(s.key) == 0 {
		key := make([]byte, sha256.Size)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, err
		}
		s.key = key
	}

	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(raw)

	return mac.Sum(raw), nil
}

func (s *restartCookieSealer) open(cookie []byte, now time.Time) (openedRestartCookie, bool) {
	var header restartCookieHeader
	headerSize := binary.Size(header)
	if len(s.key) == 0 || len(cookie) < headerSize+initChunkMinLength+sha256.Size {
		return openedRestartCookie{}, false
	}

	raw := cookie[:len(cookie)-sha256.Size]
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(raw)
	if !hmac.Equal(mac.Sum(nil), cookie[len(raw):]) {
		return openedRestartCookie{}, false
	}

	if _, err := binary.Decode(raw, binary.BigEndian, &header); err != nil {
		return openedRestartCookie{}, false
	}

	var peerInit chunkInitCommon
	if err := peerInit.unmarshal(raw[headerSize:]); err != nil {
		return openedRestartCookie{}, false
	}

	age := now.Sub(time.Unix(0, header.IssuedAt))
	fresh := age >= 0 && age <= restartCookieLifetime
	var staleness uint32
	if !fresh && age > restartCookieLifetime {
		excessMicros := min((age - restartCookieLifetime).Microseconds(), math.MaxUint32)
		staleness = uint32(excessMicros) //nolint:gosec // non-negative and clamped to MaxUint32 above.
	}

	return openedRestartCookie{
		candidate: restartCandidate{
			localTieTag: header.LocalTieTag,
			peerTieTag:  header.PeerTieTag,
			localTag:    header.LocalTag,
			localTSN:    header.LocalTSN,
		},
		peerInit:  peerInit,
		fresh:     fresh,
		staleness: staleness,
	}, true
}
