export type Finding = {
  id: string;
  rule_id: string;
  asset: string;
  path: string;
  line: number;
  end_line?: number;
  algorithm: string;
  purpose: string;
  classification: string;
  confidence: string;
  evidence: string;
  recommendation: string;
};
export type Scan = {
  schema_version: string;
  scanner_version: string;
  target: string;
  files_scanned: number;
  findings: Finding[];
  warnings?: string[];
  started_at?: string;
  finished_at?: string;
};
export type TLSObservation = {
  host: string;
  ip?: string;
  port: string;
  tls_version?: string;
  cipher_suite?: string;
  alpn?: string;
  peer_certificates?: {
    subject: string;
    issuer: string;
    public_key_algorithm: string;
    signature_algorithm: string;
    not_after: string;
    dns_names?: string[];
    sha256: string;
  }[];
  verified: boolean;
  duration_ms: number;
  observed_at: string;
  provider: string;
  key_exchange_group: string;
  classification: string;
  error?: string;
};
export type RiskInputs = {
  confidentiality_lifetime?: number;
  sensitivity?: number;
  exposure?: number;
  criticality?: number;
  lead_time?: number;
};
export type TaskState = { status?: string; owner?: string; due_date?: string };
