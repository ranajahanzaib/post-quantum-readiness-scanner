package analyzers

import (
	"context"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/models"
)

type GoAnalyzer struct{}

var stringLiterals = regexp.MustCompile("\"(?:\\\\.|[^\"\\\\])*\"|`[^`]*`")

func sanitizeEvidence(text string) string {
	return stringLiterals.ReplaceAllString(strings.TrimSpace(text), `"<redacted>"`)
}

var rules = map[string]struct{ alg, purpose, class, rec string }{
	"crypto/rsa.GenerateKey":       {"RSA", "key generation", "quantum-vulnerable", "Plan migration of RSA key use to a supported post-quantum signature or key-encapsulation protocol."},
	"crypto/rsa.EncryptOAEP":       {"RSA", "key transport", "quantum-vulnerable", "Replace RSA key transport with an ML-KEM based protocol or envelope designed for this system."},
	"crypto/rsa.DecryptOAEP":       {"RSA", "key transport", "quantum-vulnerable", "Replace RSA key transport with an ML-KEM based protocol or envelope designed for this system."},
	"crypto/rsa.EncryptPKCS1v15":   {"RSA", "encryption", "quantum-vulnerable", "Replace RSA key transport with an ML-KEM based protocol or envelope designed for this system."},
	"crypto/rsa.DecryptPKCS1v15":   {"RSA", "encryption", "quantum-vulnerable", "Replace RSA key transport with an ML-KEM based protocol or envelope designed for this system."},
	"crypto/rsa.SignPKCS1v15":      {"RSA", "signature", "quantum-vulnerable", "Plan migration to ML-DSA where protocol and ecosystem support it."},
	"crypto/rsa.SignPSS":           {"RSA", "signature", "quantum-vulnerable", "Plan migration to ML-DSA where protocol and ecosystem support it."},
	"crypto/rsa.VerifyPKCS1v15":    {"RSA", "signature verification", "quantum-vulnerable", "Plan migration to ML-DSA where protocol and ecosystem support it."},
	"crypto/rsa.VerifyPSS":         {"RSA", "signature verification", "quantum-vulnerable", "Plan migration to ML-DSA where protocol and ecosystem support it."},
	"crypto/ecdsa.GenerateKey":     {"ECDSA", "key generation", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/ecdsa.Sign":            {"ECDSA", "signature", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/ecdsa.Verify":          {"ECDSA", "signature verification", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/ed25519.GenerateKey":   {"EdDSA", "key generation", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/ed25519.Sign":          {"EdDSA", "signature", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/ed25519.Verify":        {"EdDSA", "signature verification", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/dsa.GenerateKey":       {"DSA", "key generation", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/dsa.Sign":              {"DSA", "signature", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/dsa.Verify":            {"DSA", "signature verification", "quantum-vulnerable", "Plan migration to ML-DSA where supported."},
	"crypto/ecdh.X25519":           {"X25519", "key agreement", "quantum-vulnerable", "Evaluate an RFC standardized hybrid key-agreement group for TLS or an applicable protocol."},
	"crypto/ecdh.P256":             {"ECDH", "key agreement", "quantum-vulnerable", "Evaluate a standardized hybrid key-agreement group for TLS or an applicable protocol."},
	"crypto/ecdh.P384":             {"ECDH", "key agreement", "quantum-vulnerable", "Evaluate a standardized hybrid key-agreement group for TLS or an applicable protocol."},
	"crypto/ecdh.P521":             {"ECDH", "key agreement", "quantum-vulnerable", "Evaluate a standardized hybrid key-agreement group for TLS or an applicable protocol."},
	"crypto/mlkem.GenerateKey768":  {"ML-KEM-768", "key generation", "post-quantum", "Confirm protocol integration and provider validation; Go API availability depends on the target Go version."},
	"crypto/mlkem.GenerateKey1024": {"ML-KEM-1024", "key generation", "post-quantum", "Confirm protocol integration and provider validation; Go API availability depends on the target Go version."},
	"crypto/mldsa.GenerateKey":     {"ML-DSA", "key generation", "post-quantum", "Confirm parameter set, protocol integration, and provider validation."},
	"crypto/mldsa.NewPrivateKey":   {"ML-DSA", "key import", "post-quantum", "Confirm parameter set, protocol integration, and provider validation."},
	"crypto/mldsa.Verify":          {"ML-DSA", "signature verification", "post-quantum", "Confirm parameter set, protocol integration, and provider validation."},
}

const maxSourceFiles = 50000
const maxSourceBytes = int64(512 * 1024 * 1024)

func (a GoAnalyzer) Scan(root string) ([]models.Finding, int, []string, error) {
	return a.ScanContext(context.Background(), root)
}

func (GoAnalyzer) ScanContext(ctx context.Context, root string) ([]models.Finding, int, []string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, 0, nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, 0, nil, err
	}
	if !info.IsDir() {
		return nil, 0, nil, fmt.Errorf("target must be a directory")
	}
	var findings []models.Finding
	files := 0
	var totalBytes int64
	var warnings []string
	err = filepath.WalkDir(abs, func(path string, d os.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			warnings = append(warnings, "could not access a directory or file within the scan target")
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != abs && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" || d.Name() == "node_modules" || d.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		rel, e := filepath.Rel(abs, path)
		if e != nil {
			return nil
		}
		if strings.HasSuffix(rel, "_test.go") == false && strings.Contains(rel, "/testdata/") {
			return nil
		}
		st, e := os.Stat(path)
		if e != nil || st.Size() > 2*1024*1024 {
			warnings = append(warnings, "skipped unreadable or oversized file: "+rel)
			return nil
		}
		if files >= maxSourceFiles || totalBytes+st.Size() > maxSourceBytes {
			return fmt.Errorf("repository scan budget exceeded")
		}
		totalBytes += st.Size()
		src, e := os.ReadFile(path)
		if e != nil {
			warnings = append(warnings, "could not read: "+rel)
			return nil
		}
		fset := token.NewFileSet()
		file, e := parser.ParseFile(fset, path, src, parser.ParseComments)
		if e != nil {
			warnings = append(warnings, "parse error in "+rel)
			return nil
		}
		files++
		aliases := map[string]string{}
		for _, im := range file.Imports {
			imp, _ := strconv.Unquote(im.Path.Value)
			name := filepath.Base(imp)
			if im.Name != nil {
				name = im.Name.Name
			}
			aliases[name] = imp
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if ctx.Err() != nil {
				return false
			}
			if literal, ok := n.(*ast.CompositeLit); ok {
				if typeSelector, ok := literal.Type.(*ast.SelectorExpr); ok {
					if pkg, ok := typeSelector.X.(*ast.Ident); ok && aliases[pkg.Name] == "crypto/tls" && typeSelector.Sel.Name == "Config" {
						for _, element := range literal.Elts {
							field, ok := element.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							key, ok := field.Key.(*ast.Ident)
							if !ok {
								continue
							}
							algorithm, classification, recommendation := "TLS", "configuration", "Review this TLS setting under the selected protocol and cryptographic policy; configuration alone does not prove runtime negotiation."
							if key.Name == "CurvePreferences" {
								algorithm = "TLS named groups"
								classification = "configured usage"
								recommendation = "Confirm the server's negotiated group with an authorized TLS probe; assess hybrid key agreement separately from certificate signatures."
								if list, ok := field.Value.(*ast.CompositeLit); ok && len(list.Elts) > 0 {
									knownClassical, allKnown := true, true
									for _, value := range list.Elts {
										name := ""
										ast.Inspect(value, func(node ast.Node) bool {
											if x, ok := node.(*ast.Ident); ok {
												name = x.Name
												return false
											}
											return true
										})
										switch name {
										case "X25519", "CurveP256", "CurveP384", "CurveP521":
										case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
											knownClassical = false
										default:
											allKnown = false
										}
									}
									if knownClassical && allKnown {
										classification = "classical-only configuration"
										recommendation = "The explicit curve preference list contains only classical groups; evaluate an applicable standardized hybrid key-agreement group and verify negotiation with the native scanner."
									}
								}
							} else if key.Name != "MinVersion" && key.Name != "MaxVersion" && key.Name != "CipherSuites" {
								continue
							}
							pos, end := fset.Position(field.Pos()), fset.Position(field.End())
							excerpt := sanitizeEvidence(string(src[pos.Offset:end.Offset]))
							if len(excerpt) > 240 {
								excerpt = excerpt[:240] + "…"
							}
							ruleID := "GO-TLS-CONFIG-" + strings.ToUpper(key.Name)
							hash := sha256.Sum256([]byte(rel + ":" + strconv.Itoa(pos.Line) + ":" + ruleID))
							findings = append(findings, models.Finding{ID: fmt.Sprintf("go-%x", hash[:6]), RuleID: ruleID, Asset: rel, Path: rel, Line: pos.Line, EndLine: end.Line, Language: "Go", Library: "crypto/tls", API: "tls.Config." + key.Name, Algorithm: algorithm, Purpose: "TLS configuration", Classification: classification, Confidence: "high", Evidence: excerpt, Recommendation: recommendation, ObservedAt: time.Now().UTC()})
						}
					}
				}
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			imp := aliases[id.Name]
			base := filepath.Base(imp)
			key := imp + "." + sel.Sel.Name
			spec, ok := rules[key]
			if !ok {
				return true
			}
			pos := fset.Position(call.Pos())
			end := fset.Position(call.End())
			excerpt := sanitizeEvidence(string(src[pos.Offset:end.Offset]))
			if len(excerpt) > 240 {
				excerpt = excerpt[:240] + "…"
			}
			h := sha256.Sum256([]byte(rel + ":" + strconv.Itoa(pos.Line) + ":" + key))
			findings = append(findings, models.Finding{ID: fmt.Sprintf("go-%x", h[:6]), RuleID: "GO-CRYPTO-" + strings.ToUpper(strings.ReplaceAll(base+"."+sel.Sel.Name, ".", "-")), Asset: rel, Path: rel, Line: pos.Line, EndLine: end.Line, Language: "Go", Library: imp, API: base + "." + sel.Sel.Name, Algorithm: spec.alg, Purpose: spec.purpose, Classification: spec.class, Confidence: "high", Evidence: excerpt, Recommendation: spec.rec, ObservedAt: time.Now().UTC()})
			return true
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	})
	return findings, files, warnings, err
}
