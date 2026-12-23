package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayRefusesArguments(t *testing.T) {
	var out bytes.Buffer
	if run([]string{"127.0.0.1:55439"}, bytes.NewReader(nil), &out) != 2 || out.Len() != 0 {
		t.Fatal("unexpected configurable destination")
	}
}

func TestRelayPreservesBytesAndHalfClose(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(5*time.Second))
	payload := []byte{0, 1, 13, 10, 255, 8}
	response := []byte{22, 3, 3, 0, 2, 255}
	done := make(chan error, 1)
	go func() {
		peer, err := listener.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(5*time.Second))
		got, err := io.ReadAll(peer)
		if err == nil && !bytes.Equal(got, payload) {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			_, err = peer.Write(response)
		}
		done <- err
	}()
	conn, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := relay(conn, bytes.NewReader(payload), &out); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || !bytes.Equal(out.Bytes(), response) {
		t.Fatal("byte transport or half-close failed", err)
	}
}
