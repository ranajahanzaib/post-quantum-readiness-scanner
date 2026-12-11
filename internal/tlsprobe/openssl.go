package tlsprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/models"
)

var groupLine = regexp.MustCompile(`NamedGroup:\s*([^\s(]+)`)
var standardizedHybridGroups = map[string]bool{"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true}

// OpenSSLCapabilities reports TLS 1.3 groups exposed by the installed OpenSSL provider.
func OpenSSLCapabilities(ctx context.Context) ([]string, error) {
	binary, err := exec.LookPath("openssl")
	if err != nil {
		return nil, fmt.Errorf("OpenSSL is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "list", "-tls-groups", "-tls1_3").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("could not inspect OpenSSL group capabilities")
	}
	text := strings.TrimSpace(string(out))
	if text == "" {
		return []string{}, nil
	}
	return strings.Split(text, ":"), nil
}

// ProbeOpenSSL performs a single fresh TLS 1.3 handshake, optionally restricted to
// one provider-supported group. Certificate and hostname verification are mandatory.
func ProbeOpenSSL(ctx context.Context, endpoint, group, caFile string) models.TLSObservation {
	started := time.Now()
	out := models.TLSObservation{Provider: "OpenSSL s_client", ObservedAt: started.UTC(), KeyExchangeGroup: "unknown", Classification: "insufficient evidence"}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		out.Error = "endpoint must be hostname:port"
		return out
	}
	if host == "" || strings.ContainsAny(host, "/\\@ \t\r\n") || strings.HasPrefix(host, "-") {
		out.Error = "invalid endpoint hostname"
		return out
	}
	portNumber, portErr := strconv.Atoi(port)
	if portErr != nil || portNumber < 1 || portNumber > 65535 {
		out.Error = "invalid endpoint port"
		return out
	}
	out.Host = host
	out.Port = port
	binary, err := exec.LookPath("openssl")
	if err != nil {
		out.Error = "OpenSSL provider unavailable"
		return out
	}
	providerGroup := group
	if group != "" {
		groups, e := OpenSSLCapabilities(ctx)
		if e != nil {
			out.Error = e.Error()
			return out
		}
		found := false
		for _, g := range groups {
			if strings.EqualFold(g, group) {
				found = true
				providerGroup = g
				break
			}
		}
		if !found {
			out.Error = "requested group is not exposed by the installed OpenSSL provider"
			return out
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := []string{"s_client", "-connect", endpoint, "-verify_return_error", "-showcerts", "-trace", "-no_ticket", "-tls1_3"}
	if net.ParseIP(host) != nil {
		args = append(args, "-verify_ip", host)
	} else {
		args = append(args, "-servername", host, "-verify_hostname", host)
	}
	if group != "" {
		args = append(args, "-groups", providerGroup)
	}
	if caFile != "" {
		absolute, pathErr := filepath.Abs(caFile)
		if pathErr != nil {
			out.Error = "invalid CA bundle path"
			return out
		}
		info, statErr := os.Stat(absolute)
		if statErr != nil || !info.Mode().IsRegular() {
			out.Error = "CA bundle must be a regular file"
			return out
		}
		args = append(args, "-CAfile", absolute)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = strings.NewReader("")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err = cmd.Run()
	text := output.String()
	out.DurationMS = time.Since(started).Milliseconds()
	if ctx.Err() != nil {
		out.Error = "TLS probe timed out"
		return out
	}
	if err != nil {
		out.Error = "OpenSSL TLS handshake failed: " + strings.TrimSpace(err.Error())
		return out
	}
	if !strings.Contains(text, "Verification: OK") && !strings.Contains(text, "Verify return code: 0 (ok)") {
		out.Error = "OpenSSL did not confirm trusted certificate and hostname verification"
		return out
	}
	out.Verified = true
	out.TLSVersion = parseLine(text, "Protocol version:")
	if out.TLSVersion == "" {
		out.TLSVersion = parseLine(text, "Protocol  :")
	}
	out.CipherSuite = parseLine(text, "Ciphersuite:")
	if out.CipherSuite == "" {
		out.CipherSuite = parseLine(text, "Cipher    :")
	}
	out.ALPN = parseLine(text, "ALPN protocol:")
	out.KeyExchangeGroup = serverHelloGroup(text)
	for _, cert := range parseCertificates(text) {
		out.PeerCertificates = append(out.PeerCertificates, cert)
	}
	if out.KeyExchangeGroup == "unknown" {
		out.Classification = "insufficient evidence: OpenSSL did not expose the selected group"
	} else if standardizedHybridGroups[out.KeyExchangeGroup] {
		out.Classification = "hybrid negotiated"
	} else {
		out.Classification = "classical group negotiated"
	}
	return out
}
func parseLine(text, prefix string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}
func serverHelloGroup(text string) string {
	start := strings.Index(text, "ServerHello,")
	if start < 0 {
		return "unknown"
	}
	end := strings.Index(text[start:], "EncryptedExtensions,")
	if end < 0 {
		end = len(text) - start
	}
	block := text[start : start+end]
	key := strings.Index(block, "extension_type=key_share")
	if key < 0 {
		return "unknown"
	}
	match := groupLine.FindStringSubmatch(block[key:])
	if len(match) < 2 {
		return "unknown"
	}
	name := match[1]
	switch {
	case strings.Contains(strings.ToLower(name), "x25519mlkem768"):
		return "X25519MLKEM768"
	case strings.Contains(strings.ToLower(name), "secp256r1mlkem768"):
		return "SecP256r1MLKEM768"
	case strings.Contains(strings.ToLower(name), "secp384r1mlkem1024"):
		return "SecP384r1MLKEM1024"
	case strings.Contains(strings.ToLower(name), "x25519"):
		return "X25519"
	case strings.Contains(strings.ToLower(name), "secp256r1"):
		return "P-256"
	case strings.Contains(strings.ToLower(name), "secp384r1"):
		return "P-384"
	case strings.Contains(strings.ToLower(name), "secp521r1"):
		return "P-521"
	default:
		return name
	}
}
func parseCertificates(output string) []models.Certificate {
	var result []models.Certificate
	seen := make(map[string]struct{})
	rest := []byte(output)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		fingerprint := hex.EncodeToString(sum[:])
		if _, ok := seen[fingerprint]; ok {
			continue
		}
		seen[fingerprint] = struct{}{}
		result = append(result, models.Certificate{Subject: cert.Subject.String(), Issuer: cert.Issuer.String(), PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(), SignatureAlgorithm: cert.SignatureAlgorithm.String(), NotAfter: cert.NotAfter.UTC(), DNSNames: cert.DNSNames, SHA256: fingerprint})
	}
	return result
}
