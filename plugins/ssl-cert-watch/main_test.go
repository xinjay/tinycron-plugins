package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

func startTestTLSServer(t *testing.T, notAfter time.Time) (string, *x509.CertPool) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	return ln.Addr().String(), pool
}

func TestSSLCertWatchThreshold(t *testing.T) {
	okAddr, okPool := startTestTLSServer(t, time.Now().Add(45*24*time.Hour))
	soonAddr, soonPool := startTestTLSServer(t, time.Now().Add(5*24*time.Hour))

	var buf bytes.Buffer
	log := sdk.NewLogger(&buf)

	okIn := &sdk.Input{
		Config: map[string]any{"targets": okAddr, "warn_days": 14, "timeout_sec": 3, "verify_chain": true},
	}
	if err := runCheck(context.Background(), okIn, log, &tls.Config{RootCAs: okPool}); err != nil {
		t.Fatalf("expected valid cert check pass, got %v", err)
	}

	soonIn := &sdk.Input{
		Config: map[string]any{"targets": soonAddr, "warn_days": 14, "timeout_sec": 3, "verify_chain": true},
	}
	if err := runCheck(context.Background(), soonIn, log, &tls.Config{RootCAs: soonPool}); err == nil {
		t.Fatalf("expected expiring cert check fail when remaining < warn_days")
	}
}
