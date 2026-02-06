package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const doqALPN = "doq"

// ServeDoQ starts a DoQ (DNS over QUIC) server. It blocks until the listener fails.
func ServeDoQ(handler *Handler, port int, tlsCert, tlsKey string) error {
	if port <= 0 {
		port = 8853
	}
	cert, err := tls.LoadX509KeyPair(tlsCert, tlsKey)
	if err != nil {
		return fmt.Errorf("doq tls: %w", err)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{doqALPN},
	}
	addr := net.JoinHostPort("", strconv.Itoa(port))
	listener, err := quic.ListenAddr(addr, tlsConfig, &quic.Config{})
	if err != nil {
		return fmt.Errorf("doq listen: %w", err)
	}
	defer listener.Close()
	logging.Infof("DoQ server listening on port %d", port)
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return err
		}
		go handleDoQConn(conn, handler)
	}
}

func handleDoQConn(conn *quic.Conn, handler *Handler) {
	defer conn.CloseWithError(0, "")
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go handleDoQStream(stream, handler)
	}
}

func handleDoQStream(stream *quic.Stream, handler *Handler) {
	defer stream.Close()
	stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	stream.SetWriteDeadline(time.Now().Add(10 * time.Second))

	// Read 2-byte length + message (RFC 9250)
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		return
	}
	msgLen := binary.BigEndian.Uint16(lenBuf)
	msgBuf := make([]byte, msgLen)
	if _, err := io.ReadFull(stream, msgBuf); err != nil {
		return
	}
	req := new(dns.Msg)
	if err := req.Unpack(msgBuf); err != nil {
		return
	}

	resp := handler.Handle(req)
	packed, err := resp.Pack()
	if err != nil {
		return
	}
	// Write 2-byte length + response
	binary.BigEndian.PutUint16(lenBuf, uint16(len(packed)))
	if _, err := stream.Write(lenBuf); err != nil {
		return
	}
	if _, err := stream.Write(packed); err != nil {
		return
	}
}
