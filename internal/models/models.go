package models

import "time"

const SchemaVersion = "1.0.0"

type Finding struct {
	ID             string    `json:"id"`
	RuleID         string    `json:"rule_id"`
	Asset          string    `json:"asset"`
	Path           string    `json:"path,omitempty"`
	Line           int       `json:"line,omitempty"`
	EndLine        int       `json:"end_line,omitempty"`
	Language       string    `json:"language,omitempty"`
	Library        string    `json:"library,omitempty"`
	API            string    `json:"api,omitempty"`
	Algorithm      string    `json:"algorithm"`
	Purpose        string    `json:"purpose"`
	Classification string    `json:"classification"`
	Confidence     string    `json:"confidence"`
	Evidence       string    `json:"evidence"`
	Recommendation string    `json:"recommendation"`
	ObservedAt     time.Time `json:"observed_at"`
}
type Scan struct {
	SchemaVersion  string    `json:"schema_version"`
	ScannerVersion string    `json:"scanner_version"`
	Target         string    `json:"target"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
	FilesScanned   int       `json:"files_scanned"`
	Findings       []Finding `json:"findings"`
	Warnings       []string  `json:"warnings"`
}
type TLSObservation struct {
	Host             string        `json:"host"`
	IP               string        `json:"ip,omitempty"`
	Port             string        `json:"port"`
	TLSVersion       string        `json:"tls_version,omitempty"`
	CipherSuite      string        `json:"cipher_suite,omitempty"`
	ALPN             string        `json:"alpn,omitempty"`
	PeerCertificates []Certificate `json:"peer_certificates,omitempty"`
	Verified         bool          `json:"verified"`
	DurationMS       int64         `json:"duration_ms"`
	ObservedAt       time.Time     `json:"observed_at"`
	Provider         string        `json:"provider"`
	KeyExchangeGroup string        `json:"key_exchange_group"`
	Classification   string        `json:"classification"`
	Error            string        `json:"error,omitempty"`
}
type Certificate struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	NotAfter           time.Time `json:"not_after"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	SHA256             string    `json:"sha256"`
}
