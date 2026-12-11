package tlsprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testCertificate(t *testing.T) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPEM, keyPEM
}
func opensslAvailable(t *testing.T, group string) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("OpenSSL is not installed")
	}
	if group != "" {
		groups, err := OpenSSLCapabilities(context.Background())
		if err != nil {
			t.Skip(err)
		}
		supported := false
		for _, g := range groups {
			if strings.EqualFold(g, group) {
				supported = true
			}
		}
		if !supported {
			t.Skipf("OpenSSL does not expose %s", group)
		}
	}
}
func TestOpenSSLReportsVerifiedNegotiatedGroup(t *testing.T) {
	opensslAvailable(t, "X25519")
	certificate, certPEM, _ := testCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
	defer tlsListener.Close()
	go func() {
		conn, acceptErr := tlsListener.Accept()
		if acceptErr == nil {
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	caPath := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	observation := ProbeOpenSSL(context.Background(), tlsListener.Addr().String(), "X25519", caPath)
	if observation.Error != "" {
		t.Fatalf("OpenSSL probe failed: %s", observation.Error)
	}
	if !observation.Verified {
		t.Fatal("TLS certificate was not verified")
	}
	if observation.TLSVersion != "TLSv1.3" {
		t.Fatalf("TLS version = %q", observation.TLSVersion)
	}
	if observation.KeyExchangeGroup != "X25519" {
		t.Fatalf("negotiated group = %q", observation.KeyExchangeGroup)
	}
	if len(observation.PeerCertificates) != 1 {
		t.Fatalf("certificate count = %d", len(observation.PeerCertificates))
	}
	if observation.PeerCertificates[0].PublicKeyAlgorithm != "RSA" {
		t.Fatalf("certificate key algorithm = %q", observation.PeerCertificates[0].PublicKeyAlgorithm)
	}
}
func TestOpenSSLNegotiatesHybridGroupWhenServerSupportsIt(t *testing.T) {
	opensslAvailable(t, "X25519MLKEM768")
	_, certPEM, keyPEM := testCertificate(t)
	dir := t.TempDir()
	certPath := dir + "/server.pem"
	keyPath := dir + "/server-key.pem"
	caPath := dir + "/ca.pem"
	for path, data := range map[string][]byte{certPath: certPEM, keyPath: keyPEM, caPath: certPEM} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	reserve, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.Addr().(*net.TCPAddr).Port
	if err := reserve.Close(); err != nil {
		t.Fatal(err)
	}
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	cmd := exec.Command("openssl", "s_server", "-accept", endpoint, "-cert", certPath, "-key", keyPath, "-tls1_3", "-groups", "X25519MLKEM768", "-quiet")
	var serverLog bytes.Buffer
	cmd.Stdout = &serverLog
	cmd.Stderr = &serverLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", endpoint, 50*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("local OpenSSL TLS server did not start: %s", serverLog.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	observation := ProbeOpenSSL(context.Background(), endpoint, "X25519MLKEM768", caPath)
	if observation.Error != "" {
		t.Fatalf("hybrid TLS probe failed: %s; server: %s", observation.Error, serverLog.String())
	}
	if observation.KeyExchangeGroup != "X25519MLKEM768" {
		t.Fatalf("selected group = %q", observation.KeyExchangeGroup)
	}
	if observation.Classification != "hybrid negotiated" {
		t.Fatalf("classification = %q", observation.Classification)
	}
	if len(observation.PeerCertificates) != 1 || observation.PeerCertificates[0].PublicKeyAlgorithm != "RSA" {
		t.Fatalf("certificate authentication dimension was not kept independent: %+v", observation.PeerCertificates)
	}
}
