// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"encoding/binary"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandshakeExchangeSelection(t *testing.T) {
	for _, tc := range []struct {
		name            string
		active, delayed bool
	}{
		{"early INIT", true, false},
		{"late INIT", true, true},
		{"early INIT ACK", false, false},
		{"late INIT ACK", false, true},
	} {
		for mode, interleaving := range map[string]bool{"DATA": false, "I-DATA": true} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					testHandshakeDelivery(t, tc.active, tc.delayed, interleaving)
				})
			})
		}
	}
}

func testHandshakeDelivery(t *testing.T, active, delayed, interleaving bool) {
	start := func(tag, tsn uint32, client bool) (*Association, net.Conn) {
		local, wire := net.Pipe()
		assoc := newUnestablishedTestAssociation(t, testAssociationSetup{
			config: Config{NetConn: local}, options: []AssociationOption{WithEnableInterleaving(interleaving)},
			localTag: tag, hasLocalTag: true, localTSN: tsn, hasLocalTSN: true,
		})
		t.Cleanup(func() { require.NoError(t, wire.Close()) })
		if client {
			assoc.initClient()
		} else {
			assoc.initServer()
		}
		return assoc, wire
	}
	read := func(wire net.Conn, typ chunkType, tag uint32) []byte {
		t.Helper()
		buf := make([]byte, 4096)
		n, err := wire.Read(buf)
		require.NoError(t, err)
		require.Greater(t, n, packetHeaderSize)
		require.Equal(t, typ, chunkType(buf[packetHeaderSize]))
		assert.Equal(t, tag, binary.BigEndian.Uint32(buf[4:]), "recipient of %s", typ)
		return buf[:n]
	}
	send := func(wire net.Conn, raw []byte) {
		t.Helper()
		_, err := wire.Write(raw)
		require.NoError(t, err)
		synctest.Wait()
	}

	a, wa := start(101, 1000, true)
	initA := read(wa, ctInit, 0)
	old, wo := start(202, 2000, active)
	var earlier []byte
	if active {
		earlier = read(wo, ctInit, 0)
	} else {
		send(wo, initA)
		earlier = read(wo, ctInitAck, 101)
	}
	require.NoError(t, old.Close())

	b, wb := start(303, 3000, !active)
	if active {
		send(wb, initA)
		ack := read(wb, ctInitAck, 101)
		answerEarlier := func() {
			send(wa, earlier)
			read(wa, ctInitAck, 202)
		}
		if !delayed {
			answerEarlier()
		}
		send(wa, ack)
		send(wb, read(wa, ctCookieEcho, 303))
		confirmation := read(wb, ctCookieAck, 101)
		if delayed {
			answerEarlier()
		}
		// Let T1-cookie expire, but release the original confirmation
		// independently of where the retry went.
		read(wa, ctCookieEcho, 303)
		send(wa, confirmation)
	} else {
		initB := read(wb, ctInit, 0)
		answerEarlier := func() {
			send(wa, earlier)
			read(wa, ctCookieEcho, 202)
		}
		if !delayed {
			answerEarlier()
		}
		send(wa, initB)
		send(wb, read(wa, ctInitAck, 303))
		echo := read(wb, ctCookieEcho, 101)
		if delayed {
			answerEarlier()
		}
		send(wa, echo)
		send(wb, read(wa, ctCookieAck, 303))
	}
	requireHandshakeCompleted(t, a)
	assert.Equal(t, uint32(2999), a.peerLastTSN())
	requireHandshakeCompleted(t, b)

	left, err := a.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	right, err := b.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = left.Write([]byte("from A"))
	require.NoError(t, err)
	_, err = right.Write([]byte("from B"))
	require.NoError(t, err)
	typ := ctPayloadData
	if interleaving {
		typ = ctIData
	}
	toB := read(wa, typ, 303)
	toA := read(wb, typ, 101)
	send(wb, toB)
	send(wa, toA)
	for stream, want := range map[*Stream]string{left: "from B", right: "from A"} {
		require.NoError(t, stream.SetReadDeadline(time.Now().Add(time.Second)))
		buf := make([]byte, 32)
		n, err := stream.Read(buf)
		require.NoError(t, stream.SetReadDeadline(time.Time{}))
		require.NoError(t, err)
		require.Equal(t, want, string(buf[:n]))
	}
}
