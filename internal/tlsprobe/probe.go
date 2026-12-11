package tlsprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/models"
)

// Probe performs one verified handshake to an explicitly supplied DNS host and port.
// It reports only negotiated values exposed by Go's TLS API; Go does not expose the
// negotiated TLS 1.3 key-exchange group, so that field remains unknown.
func Probe(ctx context.Context, endpoint string) models.TLSObservation {
	started := time.Now()
	out := models.TLSObservation{Provider: "Go crypto/tls", ObservedAt: started.UTC(), KeyExchangeGroup: "unknown", Classification: "insufficient evidence"}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		out.Error = "endpoint must be host:port"
		return out
	}
	out.Host = host
	out.Port = port
	if strings.TrimSpace(host) == "" {
		out.Error = "hostname or IP address is required"
		return out
	}
	// Reject URL shaped and malformed host input before DNS resolution.
	if strings.ContainsAny(host, "/\\@ ") {
		out.Error = "invalid hostname"
		return out
	}
	if _, err = url.Parse("https://" + host); err != nil {
		out.Error = "invalid hostname"
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 8 * time.Second}
	tlsDialer := tls.Dialer{NetDialer: &dialer, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	connRaw, err := tlsDialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		out.Error = err.Error()
		out.DurationMS = time.Since(started).Milliseconds()
		return out
	}
	conn := connRaw.(*tls.Conn)
	defer conn.Close()
	select {
	case <-ctx.Done():
		out.Error = ctx.Err().Error()
		return out
	default:
	}
	state := conn.ConnectionState()
	out.TLSVersion = tls.VersionName(state.Version)
	out.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	out.ALPN = state.NegotiatedProtocol
	out.Verified = true
	remote := conn.RemoteAddr()
	if tcp, ok := remote.(*net.TCPAddr); ok {
		out.IP = tcp.IP.String()
	}
	for _, cert := range state.PeerCertificates {
		out.PeerCertificates = append(out.PeerCertificates, certificate(cert))
	}
	out.DurationMS = time.Since(started).Milliseconds()
	// A normal Go handshake does not expose key-share selection. Never infer it.
	out.Classification = "TLS handshake verified; key exchange group unknown"
	return out
}
func certificate(c *x509.Certificate) models.Certificate {
	sum := sha256.Sum256(c.Raw)
	return models.Certificate{Subject: c.Subject.String(), Issuer: c.Issuer.String(), PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(), SignatureAlgorithm: c.SignatureAlgorithm.String(), NotAfter: c.NotAfter.UTC(), DNSNames: c.DNSNames, SHA256: hex.EncodeToString(sum[:])}
}
func Validate(endpoint string) error {
	_, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("expected hostname:port: %w", err)
	}
	if port == "" {
		return fmt.Errorf("port is required")
	}
	return nil
}
