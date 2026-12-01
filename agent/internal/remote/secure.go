package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"
)

// ErrKey means that somebody tried to open a session without a key that is allowed to.
var ErrKey = errors.New("the other side does not have the key that was written down for it")

const (
	protocol      = "siemless-remote-1"
	handshakeTime = 30 * time.Second
	callTime      = 2 * time.Minute // until the agent has noticed that somebody is waiting
)

// LoadKey reads the key of this machine, or makes one the first time.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		return key, durable(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	if err != nil {
		return nil, err
	}
	if !ownerOnly(path) {
		return nil, fmt.Errorf("%s can be read by others: run chmod 600 %s, and replace the key if somebody may have it", path, path)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s is not a key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, fmt.Errorf("%s is not a key made by this program", path)
	}
	return key, nil
}

// Public is how a key is written in configs.
func Public(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

// certificate wraps the key for TLS. Nothing in it is trusted but the key.
func certificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "siemless"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

func tlsConfig(key ed25519.PrivateKey, known func(ed25519.PublicKey) bool) (*tls.Config, error) {
	cert, err := certificate(key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{protocol},
		SessionTicketsDisabled: true,
		ClientAuth:             tls.RequireAnyClientCert,
		// There is no authority to ask. VerifyConnection, which always runs, compares the other side's key with the
		// one that was written down, and TLS makes the other side prove that it has it.
		InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.NegotiatedProtocol != protocol || s.DidResume || len(s.PeerCertificates) == 0 {
				return errors.New("not a SiemLess session")
			}
			if k, ok := s.PeerCertificates[0].PublicKey.(ed25519.PublicKey); !ok || !known(k) {
				return ErrKey
			}
			return nil
		},
	}, nil
}

// Accept is the agent's side. It returns the approver whose key the other side has proven to have.
func Accept(ctx context.Context, raw net.Conn, key ed25519.PrivateKey, cfg Config) (*tls.Conn, string, error) {
	var who string
	conf, err := tlsConfig(key, func(k ed25519.PublicKey) bool {
		for _, a := range cfg.Approvers {
			if a.Key == "" {
				continue
			}
			if p, err := decodeKey(a.Key); err == nil && p.Equal(k) {
				who = a.Name
				return true
			}
		}
		return false
	})
	if err != nil {
		return nil, "", err
	}
	c := tls.Server(raw, conf)
	if err := handshake(ctx, c, handshakeTime); err != nil {
		return nil, "", err
	}
	return c, who, nil
}

// Connect is the approver's side. It goes on only with the agent that has this key.
func Connect(ctx context.Context, raw net.Conn, key ed25519.PrivateKey, agent string) (*tls.Conn, error) {
	want, err := decodeKey(agent)
	if err != nil {
		return nil, fmt.Errorf("the agent's key %w", err)
	}
	conf, err := tlsConfig(key, func(k ed25519.PublicKey) bool { return want.Equal(k) })
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, conf)
	if err := handshake(ctx, c, callTime); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func handshake(ctx context.Context, c *tls.Conn, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return c.HandshakeContext(ctx)
}

// CheckKey says whether this is a key as Public writes it.
func CheckKey(s string) error {
	if _, err := decodeKey(s); err != nil {
		return fmt.Errorf("the key %w", err)
	}
	return nil
}

// WriteFile replaces a file that only its owner may read.
func WriteFile(path string, b []byte) error { return durable(path, b) }

// Ended says whether a session ended the ordinary way. Hanging up while something is still on its way shows as a reset.
func Ended(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	for _, e := range hungUp {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
