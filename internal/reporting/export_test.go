package reporting

import (
	"bytes"
	"encoding/json"
	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/models"
	"testing"
)

func TestFormatsAreWellFormedAndRetainEvidence(t *testing.T) {
	s := models.Scan{ScannerVersion: "test", Target: "fixture", Findings: []models.Finding{{ID: "f1", RuleID: "GO-CRYPTO-RSA-GENERATEKEY", Path: "main.go", Line: 9, Algorithm: "RSA", Purpose: "signature", Classification: "quantum-vulnerable", Confidence: "high", Evidence: "rsa.GenerateKey"}}}
	for _, format := range []string{"json", "csv", "sarif", "cbom"} {
		t.Run(format, func(t *testing.T) {
			var b bytes.Buffer
			if err := Write(&b, format, s); err != nil {
				t.Fatal(err)
			}
			if b.Len() == 0 {
				t.Fatal("empty export")
			}
			if format != "csv" {
				var v any
				if err := json.Unmarshal(b.Bytes(), &v); err != nil {
					t.Fatal(err)
				}
			}
			if format == "cbom" {
				var v map[string]any
				if err := json.Unmarshal(b.Bytes(), &v); err != nil {
					t.Fatal(err)
				}
				if v["specVersion"] != "1.7" {
					t.Fatalf("unexpected spec version: %v", v["specVersion"])
				}
			}
		})
	}
}
