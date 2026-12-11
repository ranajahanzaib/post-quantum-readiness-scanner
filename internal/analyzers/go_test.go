package analyzers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoAnalyzerFindsAliasedCryptoCallsAndIgnoresComments(t *testing.T) {
	root := t.TempDir()
	src := `package sample
import r "crypto/rsa"
// rsa.GenerateKey is only mentioned here
func makeKey() { _, _ = r.GenerateKey(nil, 2048) }
`
	if err := os.WriteFile(filepath.Join(root, "sample.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	got, n, w, err := (GoAnalyzer{}).Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("files=%d want 1", n)
	}
	if len(w) > 0 {
		t.Fatalf("warnings=%v", w)
	}
	if len(got) != 1 {
		t.Fatalf("findings=%d want 1", len(got))
	}
	f := got[0]
	if f.API != "rsa.GenerateKey" || f.Line != 4 || f.Classification != "quantum-vulnerable" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}
func TestGoAnalyzerSkipsSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.go")
	if err := os.WriteFile(outside, []byte("package secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape.go")); err != nil {
		t.Skip(err)
	}
	got, n, _, err := (GoAnalyzer{}).Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || len(got) != 0 {
		t.Fatalf("followed symlink: files=%d findings=%d", n, len(got))
	}
}

func TestGoAnalyzerMatchesExactCryptoImportAndPQCAPI(t *testing.T) {
	root := t.TempDir()
	src := `package sample
import (
 "context"
 "errors"
 "strings"
  pq "crypto/mlkem"
  standard "crypto/mldsa"
  fake "example.invalid/rsa"
)
func use() {
  _, _ = pq.GenerateKey768()
  _, _ = standard.GenerateKey(standard.MLDSA44())
  _, _ = fake.GenerateKey(nil, 2048)
}
`
	if err := os.WriteFile(filepath.Join(root, "sample.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := (GoAnalyzer{}).Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, expected only the ML-KEM and ML-DSA calls: %+v", len(got), got)
	}
	if got[0].Algorithm != "ML-KEM-768" || got[1].Algorithm != "ML-DSA" {
		t.Fatalf("unexpected algorithms: %+v", got)
	}
}

func TestGoAnalyzerReportsExplicitTLSClassicalCurveRestriction(t *testing.T) {
	root := t.TempDir()
	src := `package sample
import tls "crypto/tls"
var config = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
`
	if err := os.WriteFile(filepath.Join(root, "tls.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := (GoAnalyzer{}).Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings: %+v", len(got), got)
	}
	f := got[0]
	if f.Classification != "classical-only configuration" || f.API != "tls.Config.CurvePreferences" || f.Purpose != "TLS configuration" {
		t.Fatalf("unexpected TLS configuration finding: %+v", f)
	}
}
func TestGoAnalyzerDoesNotInferClassicalOnlyForHybridCurveList(t *testing.T) {
	root := t.TempDir()
	src := `package sample
import "crypto/tls"
var config = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
`
	if err := os.WriteFile(filepath.Join(root, "tls.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := (GoAnalyzer{}).Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Classification != "configured usage" {
		t.Fatalf("unexpected classification: %+v", got)
	}
}

func TestEvidenceStringLiteralsAreRedacted(t *testing.T) {
	root := t.TempDir()
	src := `package sample
import "crypto/rsa"
func use(k *rsa.PrivateKey) { _, _ = rsa.EncryptOAEP(nil, nil, &k.PublicKey, []byte("sensitive payload"), []byte(` + "`" + `user controlled secret` + "`" + `)) }
`
	if err := os.WriteFile(filepath.Join(root, "sample.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := (GoAnalyzer{}).Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("findings=%d", len(got))
	}
	if strings.Contains(got[0].Evidence, "sensitive payload") || strings.Contains(got[0].Evidence, "user controlled secret") {
		t.Fatalf("evidence leaked a string literal: %q", got[0].Evidence)
	}
	if !strings.Contains(got[0].Evidence, "<redacted>") {
		t.Fatalf("evidence was not marked as redacted: %q", got[0].Evidence)
	}
}
func TestGoAnalyzerHonorsCancelledContext(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, err := (GoAnalyzer{}).ScanContext(ctx, root)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context canceled", err)
	}
}
