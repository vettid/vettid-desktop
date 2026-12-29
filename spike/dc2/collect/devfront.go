package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The TLS front's open connections, for /dev/freeze.
var open = struct {
	sync.Mutex
	stops []*atomic.Bool
}{}

// gated stops passing bytes once its flag is set, and never closes: a
// connection gone dead without a word (the client's TCP stays up).
type gated struct {
	net.Conn
	stop *atomic.Bool
}

func (g gated) Read(b []byte) (int, error) {
	n, err := g.Conn.Read(b)
	for g.stop.Load() {
		time.Sleep(time.Hour)
	}
	return n, err
}

// devFront plays the part of vettid-vault's dev stack for the desktop's
// `dev-relay` build (vettid-relay crate, dev.rs): a control port on
// loopback answering /dev/info (the TLS front's address) and /dev/trust
// (a TEST-ONLY root made for this run, and the relay URL
// https://relay.vettid.test), and the TLS front itself, which ends TLS
// with a certificate for relay.vettid.test from that root and forwards
// to the local relay through the delay proxy. The relay must run with
// RELAY_BASE_URL=https://relay.vettid.test (the token audience).
func devFront(ctlAddr string) error {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "DC2 TEST-ONLY root (throwaway, this run only)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	root, _ := x509.ParseCertificate(rootDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "relay.vettid.test"},
		DNSNames:     []string{"relay.vettid.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	inner := *delay
	if *edge {
		inner = 0
	}
	p, err := newProxy(strings.TrimPrefix(*relayURL, "http://"), inner)
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				u, err := net.Dial("tcp", p.addr())
				if err != nil {
					return
				}
				defer u.Close()
				stop := new(atomic.Bool)
				open.Lock()
				open.stops = append(open.stops, stop)
				open.Unlock()
				go io.Copy(u, gated{c, stop})
				io.Copy(c, gated{u, stop})
			}(c)
		}
	}()

	front := ln.Addr().String()
	if *edge {
		// The delay before TLS: what a client reaches is a delay proxy in
		// front of the TLS listener, so a handshake pays its round trips.
		e, err := newProxy(front, *delay)
		if err != nil {
			return err
		}
		front = e.addr()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/dev/info", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"relay_tls": front})
	})
	mux.HandleFunc("/dev/trust", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"tls_root_pem": string(rootPEM), "relay_url": "https://relay.vettid.test"})
	})
	// Freeze every connection open now; new ones pass.
	mux.HandleFunc("/dev/freeze", func(w http.ResponseWriter, r *http.Request) {
		open.Lock()
		n := len(open.stops)
		for _, s := range open.stops {
			s.Store(true)
		}
		open.stops = nil
		open.Unlock()
		json.NewEncoder(w).Encode(map[string]int{"frozen": n})
	})
	emit(map[string]any{"devfront": "ready", "control": "http://" + ctlAddr, "front": front, "delay_ms": delay.Milliseconds(), "edge": *edge})
	fmt.Println()
	return http.ListenAndServe(ctlAddr, mux)
}
