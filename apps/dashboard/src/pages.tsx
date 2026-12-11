import {
  ArrowDownRight,
  ArrowRight,
  CheckCircle2,
  CircleDashed,
  ExternalLink,
  FileCode2,
  Globe2,
  Upload,
  Workflow,
} from "lucide-react";
import type { ReactNode } from "react";
import type {
  Finding,
  RiskInputs,
  Scan,
  TaskState,
  TLSObservation,
} from "./types";

type StandardEntry = {
  id: string;
  title: string;
  purpose: string;
  url: string;
  algorithms: string[];
};
type Props = {
  page: string;
  scan: Scan | null;
  findings: Finding[];
  tls: TLSObservation[];
  standards: StandardEntry[];
  profiles: Record<string, RiskInputs>;
  setProfile: (id: string, key: keyof RiskInputs, value: number) => void;
  tasks: Record<string, TaskState>;
  setTask: (id: string, key: keyof TaskState, value: string) => void;
  onImport: (file?: File) => void;
  onNotice: (text: string) => void;
};
const weights: [keyof RiskInputs, number][] = [
  ["confidentiality_lifetime", 0.3],
  ["sensitivity", 0.25],
  ["exposure", 0.2],
  ["criticality", 0.15],
  ["lead_time", 0.1],
];
const score = (v: RiskInputs) =>
  weights.every(([k]) => v[k] !== undefined)
    ? weights.reduce((s, [k, w]) => s + (v[k] ?? 0) * w, 0)
    : null;
const names: (keyof RiskInputs)[] = [
  "confidentiality_lifetime",
  "sensitivity",
  "exposure",
  "criticality",
  "lead_time",
];
const labels: Record<keyof RiskInputs, string> = {
  confidentiality_lifetime: "Confidentiality lifetime",
  sensitivity: "Data sensitivity",
  exposure: "Network exposure",
  criticality: "Business criticality",
  lead_time: "Migration lead time",
};
export function WorkspacePage(p: Props) {
  const {
    page,
    scan,
    findings,
    tls,
    standards,
    profiles,
    tasks,
    setProfile,
    setTask,
    onImport,
    onNotice,
  } = p;
  if (page === "Cryptographic assets")
    return (
      <section className="panel work-panel">
        <Head
          title="Cryptographic inventory"
          detail={`${findings.length} observed source findings · evidence-based API call detection`}
        />
        <div className="wide-table">
          <table>
            <thead>
              <tr>
                <th>ALGORITHM</th>
                <th>PURPOSE</th>
                <th>SOURCE</th>
                <th>CLASSIFICATION</th>
                <th>CONFIDENCE</th>
                <th>EVIDENCE</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td>
                    <code>{f.algorithm}</code>
                  </td>
                  <td>{f.purpose}</td>
                  <td>
                    <code>
                      {f.path}:{f.line}
                    </code>
                  </td>
                  <td>
                    <Badge value={f.classification} />
                  </td>
                  <td>{f.confidence}</td>
                  <td>
                    <button
                      className="evidence-button"
                      title={f.evidence}
                      onClick={() =>
                        onNotice(`${f.path}:${f.line} — ${f.evidence}`)
                      }
                    >
                      Inspect excerpt <ArrowRight size={13} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!scan && (
            <Empty>
              Import a pqscan JSON report to populate the inventory with
              observed findings.
            </Empty>
          )}
        </div>
        <div className="panel-foot">
          Imports are local to this browser. Findings describe source calls, not
          proof of runtime execution.
        </div>
      </section>
    );
  if (page === "Repositories")
    return (
      <section className="panel work-panel">
        <Head
          title="Repository explorer"
          detail="Local source findings from imported scanner runs"
        />
        {scan ? (
          <>
            <div className="repo-summary">
              <FileCode2 />
              <div>
                <b>{scan.target}</b>
                <small>
                  {scan.files_scanned.toLocaleString()} files parsed · scanner{" "}
                  {scan.scanner_version}
                </small>
              </div>
              <Badge value="source scan" />
            </div>
            {scan.warnings?.length ? (
              <div className="warning-box">
                {scan.warnings.length} scan warning(s):{" "}
                {scan.warnings.join(" · ")}
              </div>
            ) : null}
            <div className="repo-files">
              {Array.from(new Set(findings.map((f) => f.path || f.asset))).map(
                (path) => {
                  const items = findings.filter(
                    (f) => (f.path || f.asset) === path,
                  );
                  return (
                    <details key={path}>
                      <summary>
                        <FileCode2 size={15} />
                        <code>{path}</code>
                        <span>
                          {items.length}{" "}
                          {items.length === 1 ? "finding" : "findings"}
                        </span>
                      </summary>
                      {items.map((f) => (
                        <div className="source-finding" key={f.id}>
                          <div>
                            <Badge value={f.classification} />
                            <code>
                              :{f.line} · {f.rule_id}
                            </code>
                          </div>
                          <pre>{f.evidence}</pre>
                          <p>{f.recommendation}</p>
                        </div>
                      ))}
                    </details>
                  );
                },
              )}
            </div>
          </>
        ) : (
          <Empty>
            Scan a local Go repository with{" "}
            <code>pqscan repo ./application &gt; scan.json</code>, then import
            the resulting report.
          </Empty>
        )}
      </section>
    );
  if (page === "TLS endpoints")
    return (
      <section className="panel work-panel">
        <Head
          title="TLS endpoint observations"
          detail="TLS 1.3 key agreement and certificate authentication are reported separately"
        />
        <div className="tls-toolbar">
          <div>
            <b>{tls.length}</b>
            <span>
              {" "}
              imported probe {tls.length === 1 ? "observation" : "observations"}
            </span>
          </div>
          <label className="button secondary">
            <Upload size={14} /> Import TLS observation
            <input
              hidden
              type="file"
              accept="application/json,.json"
              onChange={(e) => onImport(e.target.files?.[0])}
            />
          </label>
          <button
            className="button primary"
            onClick={() =>
              onNotice(
                "Probe only an authorized hostname. Example: pqscan tls service.example.org:443 --provider openssl --group X25519MLKEM768 > endpoint.json",
              )
            }
          >
            <Globe2 size={15} /> Probe with pqscan
          </button>
        </div>
        {tls.length ? (
          tls.map((o, i) => (
            <div className="tls-card" key={o.observed_at + i}>
              <div className="tls-card-head">
                <div>
                  <b>
                    {o.host}:{o.port}
                  </b>
                  <small>
                    {o.provider} · {new Date(o.observed_at).toLocaleString()}
                  </small>
                </div>
                <Badge value={o.classification} />
              </div>
              <div className="tls-grid">
                <Data label="TLS version" value={o.tls_version || "Unknown"} />
                <Data label="Negotiated group" value={o.key_exchange_group} />
                <Data
                  label="Cipher suite"
                  value={o.cipher_suite || "Unknown"}
                />
                <Data
                  label="Certificate trust"
                  value={o.verified ? "Verified" : "Not verified"}
                />
              </div>
              {o.peer_certificates?.map((c, n) => (
                <div className="certificate-row" key={c.sha256}>
                  <b>Certificate {n + 1}</b>
                  <span>
                    {c.public_key_algorithm} · {c.signature_algorithm}
                  </span>
                  <code>{c.sha256}</code>
                </div>
              ))}
              {o.error && <p className="warning-box">{o.error}</p>}
            </div>
          ))
        ) : (
          <Empty>
            Run an explicit probe with the native scanner. A failed hybrid-only
            probe is not proof that all endpoint configurations lack hybrid
            support.
          </Empty>
        )}
      </section>
    );
  if (page === "Exposure analysis")
    return (
      <section className="panel work-panel">
        <Head
          title="Confidentiality exposure"
          detail="Set business assumptions per observed asset. Missing values remain unscored."
        />
        <div className="risk-cards">
          {findings
            .filter(
              (f) =>
                f.purpose.includes("key agreement") ||
                f.purpose.includes("key transport") ||
                f.purpose.includes("encryption"),
            )
            .map((f) => {
              const v = profiles[f.id] ?? {},
                s = score(v);
              return (
                <article className="risk-card" key={f.id}>
                  <div className="risk-card-head">
                    <div>
                      <b>
                        {f.algorithm} · {f.purpose}
                      </b>
                      <small>
                        {f.path}:{f.line} · {f.confidence} confidence
                      </small>
                    </div>
                    <strong
                      className={
                        s === null
                          ? "unknown-score"
                          : s >= 70
                            ? "high-score"
                            : "score-value"
                      }
                    >
                      {s === null ? "Unscored" : Math.round(s)}
                    </strong>
                  </div>
                  <p>
                    Only confidentiality-related use is scored here. The score
                    is prioritization, not attack probability.
                  </p>
                  <div className="risk-fields">
                    {names.map((k) => (
                      <label key={k}>
                        {labels[k]}
                        <div>
                          <input
                            type="range"
                            min="0"
                            max="100"
                            value={v[k] ?? 0}
                            onChange={(e) =>
                              setProfile(f.id, k, Number(e.target.value))
                            }
                          />
                          <input
                            type="number"
                            min="0"
                            max="100"
                            aria-label={labels[k]}
                            value={v[k] ?? ""}
                            placeholder="Unknown"
                            onChange={(e) => {
                              if (e.target.value !== "")
                                setProfile(f.id, k, Number(e.target.value));
                            }}
                          />
                        </div>
                      </label>
                    ))}
                  </div>
                  <div className="contribution-line">
                    {names.filter((k) => v[k] === undefined).length
                      ? `Missing: ${names
                          .filter((k) => v[k] === undefined)
                          .map((k) => labels[k].toLowerCase())
                          .join(", ")}`
                      : "All five inputs supplied · weights 30 / 25 / 20 / 15 / 10%"}
                  </div>
                </article>
              );
            })}
          {!findings.some(
            (f) =>
              f.purpose.includes("key agreement") ||
              f.purpose.includes("key transport") ||
              f.purpose.includes("encryption"),
          ) && (
            <Empty>
              Imported repository findings contain no confidentiality-related
              cryptographic uses to assess. Signature findings are not scored as
              HNDL exposure.
            </Empty>
          )}
        </div>
      </section>
    );
  if (page === "Migration queue")
    return (
      <section className="panel work-panel">
        <Head
          title="Migration queue"
          detail="Actions are derived from observed cryptographic purpose and carry their source evidence"
        />
        {findings.length ? (
          findings.map((f) => {
            const task = tasks[f.id] ?? {},
              verdict =
                f.classification === "post-quantum"
                  ? "KEEP"
                  : f.purpose.includes("key agreement")
                    ? "UPGRADE TO HYBRID"
                    : f.classification === "quantum-vulnerable"
                      ? "PLAN"
                      : "ASSESSMENT INCOMPLETE";
            return (
              <article className="task-row" key={f.id}>
                <div className="task-icon">
                  <Workflow size={17} />
                </div>
                <div className="task-main">
                  <b>
                    {f.algorithm} · {f.purpose}
                  </b>
                  <small>
                    {f.path}:{f.line} · {f.rule_id}
                  </small>
                  <p>{f.recommendation}</p>
                </div>
                <div className="task-controls">
                  <Badge value={verdict} />
                  <select
                    aria-label="Migration status"
                    value={task.status ?? "planned"}
                    onChange={(e) => setTask(f.id, "status", e.target.value)}
                  >
                    <option value="planned">Planned</option>
                    <option value="in_progress">In progress</option>
                    <option value="blocked">Blocked</option>
                    <option value="complete">Complete</option>
                    <option value="exception">Exception</option>
                  </select>
                  <input
                    aria-label="Assigned owner"
                    placeholder="Assign owner"
                    value={task.owner ?? ""}
                    onChange={(e) => setTask(f.id, "owner", e.target.value)}
                  />
                  <input
                    aria-label="Target date"
                    type="date"
                    value={task.due_date ?? ""}
                    onChange={(e) => setTask(f.id, "due_date", e.target.value)}
                  />
                </div>
              </article>
            );
          })
        ) : (
          <Empty>
            Import scanner evidence before creating migration actions. No task
            is invented without a finding.
          </Empty>
        )}
        <div className="panel-foot">
          Task assignments and status are stored in this browser only until
          connected to a workspace API.
        </div>
      </section>
    );
  if (page === "Standards")
    return (
      <section className="panel work-panel">
        <Head
          title="Standards registry"
          detail="Versioned references used to ground migration recommendations"
        />
        <div className="standards-grid">
          {standards.map((s) => (
            <article className="standard-card" key={s.id}>
              <div className="standard-code">
                {s.id}
                <ArrowDownRight size={14} />
              </div>
              <h3>{s.title}</h3>
              <p>{s.purpose}</p>
              <div className="algorithm-pills">
                {s.algorithms.length ? (
                  s.algorithms.map((a) => <code key={a}>{a}</code>)
                ) : (
                  <span>General transition guidance</span>
                )}
              </div>
              <a href={s.url} target="_blank" rel="noreferrer">
                Official source <ExternalLink size={13} />
              </a>
            </article>
          ))}
        </div>
        <div className="panel-foot">
          Standards references are informational. Applicability requires the
          organization’s policy and system context.
        </div>
      </section>
    );
  if (page === "Scan history")
    return (
      <section className="panel work-panel">
        <Head
          title="Scan history"
          detail="History of scanner reports imported in this browser"
        />
        {scan ? (
          <div className="history-row">
            <CheckCircle2 />
            <div>
              <b>{scan.target}</b>
              <small>
                {scan.finished_at
                  ? new Date(scan.finished_at).toLocaleString()
                  : "Imported now"}{" "}
                · scanner {scan.scanner_version} · {scan.files_scanned} files
              </small>
            </div>
            <Badge value={`${scan.findings.length} findings`} />
          </div>
        ) : (
          <Empty>No scan report has been imported.</Empty>
        )}
      </section>
    );
  if (page === "Scanner agents")
    return (
      <section className="panel work-panel">
        <Head
          title="Native scanner"
          detail="Scanning stays on the machine where the repository or endpoint is authorized"
        />
        <div className="agent-detail">
          <div className="agent-pulse" />
          <div>
            <b>Standalone pqscan</b>
            <p>
              Run <code>pqscan doctor</code> to inspect capabilities. For source
              analysis, scan locally and import only the sanitized report.
            </p>
            <pre>
              pqscan repo ./application --format json &gt; scan.json
              <br />
              pqscan tls service.example.org:443 --provider openssl --group
              X25519MLKEM768 &gt; tls.json
            </pre>
          </div>
        </div>
      </section>
    );
  if (page === "Settings")
    return (
      <section className="panel work-panel">
        <Head
          title="Local settings"
          detail="This dashboard currently uses browser-local preferences and imports"
        />
        <Setting
          label="Color theme"
          value="Dark by default; toggle in the top bar"
        />
        <Setting
          label="Imported evidence"
          value="Repository JSON and TLS JSON are kept in browser local storage"
        />
        <Setting
          label="Private key handling"
          value="Scanner reports do not contain key material; review excerpts before sharing"
        />
        <Setting
          label="API mode"
          value="Cloudflare API is available locally on port 8788; authentication is required"
        />
      </section>
    );
  return null;
}
function Head({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="work-head">
      <div>
        <h2>{title}</h2>
        <p>{detail}</p>
      </div>
    </div>
  );
}
function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="work-empty">
      <CircleDashed size={22} />
      <b>No evidence to show</b>
      <span>{children}</span>
    </div>
  );
}
function Badge({ value }: { value: string }) {
  const tone =
    value.toLowerCase().includes("quantum-vulnerable") || value === "PLAN"
      ? "amber"
      : value.toLowerCase().includes("hybrid") || value === "UPGRADE TO HYBRID"
        ? "violet"
        : value === "KEEP" || value.toLowerCase().includes("verified")
          ? "green"
          : "slate";
  return <span className={`work-badge ${tone}`}>{value}</span>;
}
function Data({ label, value }: { label: string; value: string }) {
  return (
    <div className="data-cell">
      <small>{label}</small>
      <b>{value}</b>
    </div>
  );
}
function Setting({ label, value }: { label: string; value: string }) {
  return (
    <div className="setting-row">
      <b>{label}</b>
      <span>{value}</span>
    </div>
  );
}
