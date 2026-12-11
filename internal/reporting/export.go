package reporting

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/ranajahanzaib/post-quantum-readiness-scanner/internal/models"
)

type sarif struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}
type sarifRun struct {
	Tool    map[string]any `json:"tool"`
	Results []sarifResult  `json:"results"`
}
type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    map[string]string `json:"message"`
	Locations  []any             `json:"locations"`
	Properties map[string]any    `json:"properties"`
}

func Write(w io.Writer, format string, s models.Scan) error {
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(s)
	case "csv":
		return writeCSV(w, s)
	case "sarif":
		return writeSARIF(w, s)
	case "cbom":
		return writeCBOM(w, s)
	default:
		return fmt.Errorf("unsupported format %q (choose json, csv, sarif, cbom)", format)
	}
}
func writeCSV(w io.Writer, s models.Scan) error {
	c := csv.NewWriter(w)
	if err := c.Write([]string{"id", "rule_id", "asset", "path", "line", "algorithm", "purpose", "classification", "confidence", "evidence", "recommendation"}); err != nil {
		return err
	}
	for _, f := range s.Findings {
		if err := c.Write([]string{f.ID, f.RuleID, f.Asset, f.Path, strconv.Itoa(f.Line), f.Algorithm, f.Purpose, f.Classification, f.Confidence, f.Evidence, f.Recommendation}); err != nil {
			return err
		}
	}
	c.Flush()
	return c.Error()
}
func writeSARIF(w io.Writer, s models.Scan) error {
	results := make([]sarifResult, 0, len(s.Findings))
	for _, f := range s.Findings {
		results = append(results, sarifResult{RuleID: f.RuleID, Level: "warning", Message: map[string]string{"text": f.Algorithm + " API used for " + f.Purpose}, Locations: []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": f.Path}, "region": map[string]int{"startLine": f.Line, "endLine": f.EndLine}}}}, Properties: map[string]any{"classification": f.Classification, "confidence": f.Confidence, "evidence": f.Evidence, "recommendation": f.Recommendation}})
	}
	return json.NewEncoder(w).Encode(sarif{Version: "2.1.0", Schema: "https://json.schemastore.org/sarif-2.1.0.json", Runs: []sarifRun{{Tool: map[string]any{"driver": map[string]any{"name": "pqscan", "version": s.ScannerVersion}}, Results: results}}})
}
func writeCBOM(w io.Writer, s models.Scan) error {
	components := make([]map[string]any, 0, len(s.Findings))
	for _, f := range s.Findings {
		primitive := "pke"
		if f.Purpose == "signature" {
			primitive = "signature"
		}
		if f.Purpose == "key agreement" {
			primitive = "key-agreement"
		}
		if f.Algorithm == "ML-KEM" {
			primitive = "kem"
		}
		components = append(components, map[string]any{"type": "cryptographic-asset", "bom-ref": f.ID, "name": f.Algorithm, "description": f.Purpose + " observed by " + f.RuleID, "cryptoProperties": map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": primitive}}, "evidence": map[string]any{"occurrences": []any{map[string]any{"location": f.Path, "line": f.Line, "additionalContext": map[string]string{"evidence": f.Evidence, "confidence": f.Confidence, "classification": f.Classification}}}}})
	}
	bom := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "metadata": map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339), "tools": map[string]any{"components": []any{map[string]any{"type": "application", "name": "pqscan", "version": s.ScannerVersion}}}, "component": map[string]any{"type": "application", "name": s.Target}}, "components": components}
	return json.NewEncoder(w).Encode(bom)
}
