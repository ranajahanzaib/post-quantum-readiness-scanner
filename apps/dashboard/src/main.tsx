import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  Atom,
  BookOpen,
  Check,
  ChevronDown,
  Command,
  Download,
  FileCode2,
  FileJson,
  Filter,
  Globe2,
  Layers3,
  LockKeyhole,
  Menu,
  Moon,
  Plus,
  Radio,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  Upload,
  Workflow,
  X,
} from "lucide-react";
import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import registry from "../../../standards/registry.json";
import { WorkspacePage } from "./pages";
import "./style.css";
import type { RiskInputs, Scan, TaskState, TLSObservation } from "./types";
const nav = [
  ["Overview", Activity],
  ["Cryptographic assets", Layers3],
  ["Repositories", FileCode2],
  ["TLS endpoints", Globe2],
  ["Exposure analysis", ShieldAlert],
  ["Migration queue", Workflow],
  ["Standards", BookOpen],
] as const;
function App() {
  const [page, setPage] = useState("Overview"),
    [scan, setScan] = useState<Scan | null>(() =>
      JSON.parse(localStorage.getItem("qr-scan") || "null"),
    ),
    [tls, setTls] = useState<TLSObservation[]>(() =>
      JSON.parse(localStorage.getItem("qr-tls") || "[]"),
    ),
    [profiles, setProfiles] = useState<Record<string, RiskInputs>>(() =>
      JSON.parse(localStorage.getItem("qr-risk-profiles") || "{}"),
    ),
    [tasks, setTasks] = useState<Record<string, TaskState>>(() =>
      JSON.parse(localStorage.getItem("qr-migration-tasks") || "{}"),
    ),
    [light, setLight] = useState(false),
    [search, setSearch] = useState(""),
    [menu, setMenu] = useState(false),
    [toast, setToast] = useState("");
  const findings = scan?.findings ?? [];
  useEffect(() => {
    if (scan) localStorage.setItem("qr-scan", JSON.stringify(scan));
  }, [scan]);
  useEffect(() => localStorage.setItem("qr-tls", JSON.stringify(tls)), [tls]);
  useEffect(
    () => localStorage.setItem("qr-risk-profiles", JSON.stringify(profiles)),
    [profiles],
  );
  useEffect(
    () => localStorage.setItem("qr-migration-tasks", JSON.stringify(tasks)),
    [tasks],
  );
  function updateProfile(id: string, key: keyof RiskInputs, value: number) {
    setProfiles((p) => ({ ...p, [id]: { ...p[id], [key]: value } }));
  }
  function updateTask(id: string, key: keyof TaskState, value: string) {
    setTasks((p) => ({ ...p, [id]: { ...p[id], [key]: value } }));
  }
  const filtered = useMemo(
    () =>
      findings.filter((x) =>
        [x.algorithm, x.path, x.purpose]
          .join(" ")
          .toLowerCase()
          .includes(search.toLowerCase()),
      ),
    [findings, search],
  );
  function importFile(file?: File) {
    if (!file) return;
    file
      .text()
      .then((t) => {
        const v = JSON.parse(t) as Scan | TLSObservation;
        if (
          "schema_version" in v &&
          Array.isArray(v.findings) &&
          typeof v.files_scanned === "number"
        ) {
          setScan(v);
          setToast(`Imported ${v.findings.length} findings from ${v.target}`);
        } else if (
          "host" in v &&
          "provider" in v &&
          typeof v.verified === "boolean"
        ) {
          setTls((prev) => [
            v,
            ...prev.filter(
              (x) => x.observed_at !== v.observed_at || x.host !== v.host,
            ),
          ]);
          setToast(`Imported TLS observation for ${v.host}:${v.port}`);
        } else {
          throw Error("This file is not a pqscan repository or TLS report.");
        }
        setTimeout(() => setToast(""), 3500);
      })
      .catch(() => {
        setToast("Could not read a valid pqscan report");
        setTimeout(() => setToast(""), 3500);
      });
  }
  function exportReport() {
    if (!scan) return;
    const blob = new Blob([JSON.stringify(scan, null, 2)], {
        type: "application/json",
      }),
      a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "quantum-readiness-inventory.json";
    a.click();
    URL.revokeObjectURL(a.href);
  }
  return (
    <div className={light ? "app light" : "app"}>
      <aside className={menu ? "sidebar open" : "sidebar"}>
        <div className="brand">
          <div className="brand-mark">
            <Atom size={19} />
          </div>
          <div>
            <b>
              Quantum<span>Readiness</span>
            </b>
            <small>CRYPTOGRAPHIC INTELLIGENCE</small>
          </div>
          <button
            className="icon mobile-close"
            onClick={() => setMenu(false)}
            aria-label="Close menu"
          >
            <X />
          </button>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <button className="workspace">
          <div className="workspace-icon">L</div>
          <span>
            <b>Local workspace</b>
            <small>Browser-local inventory</small>
          </span>
          <ChevronDown size={15} />
        </button>
        <div className="nav-label">WORKSPACE</div>
        <nav>
          {nav.map(([n, I]) => (
            <button
              key={n}
              onClick={() => {
                setPage(n);
                setMenu(false);
              }}
              className={page === n ? "nav-item active" : "nav-item"}
            >
              <I size={17} />
              <span>{n}</span>
              {n === "Migration queue" && findings.length > 0 && (
                <em>{findings.length}</em>
              )}
            </button>
          ))}
        </nav>
        <div className="nav-label tools-label">OPERATIONS</div>
        <button className="nav-item" onClick={() => setPage("Scanner agents")}>
          <Radio size={17} />
          <span>Scanner agents</span>
          <i className="status-dot" />
        </button>
        <button className="nav-item" onClick={() => setPage("Scan history")}>
          <Activity size={17} />
          <span>Scan history</span>
        </button>
        <div className="side-bottom">
          <div className="agent-card">
            <div className="agent-top">
              <span className="pulse" />
              Local scanner
            </div>
            <p>
              {scan
                ? "Report imported · v" + scan.scanner_version
                : "No scanner connected"}
            </p>
            <button
              onClick={() => document.getElementById("report-file")?.click()}
            >
              <Upload size={14} /> Import scan report
            </button>
          </div>
          <button className="nav-item" onClick={() => setPage("Settings")}>
            <Settings2 size={17} />
            <span>Settings</span>
          </button>
          <div className="user">
            <div className="avatar">LO</div>
            <span>
              <b>Local operator</b>
              <small>Local browser session</small>
            </span>
            <More />
          </div>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <div className="crumb">
            <button
              className="icon hamburger"
              onClick={() => setMenu(true)}
              aria-label="Open menu"
            >
              <Menu />
            </button>
            <span>Workspace</span>
            <b>/</b>
            <strong>{page}</strong>
          </div>
          <div className="top-actions">
            <button className="searchbox">
              <Search size={15} />
              <input
                aria-label="Search"
                placeholder="Search assets, findings…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <kbd>⌘ K</kbd>
            </button>
            <button
              className="icon theme-toggle"
              onClick={() => setLight(!light)}
              aria-label="Toggle color theme"
            >
              {light ? <Moon size={17} /> : <Sun size={17} />}
            </button>
            <button className="help">?</button>
            <div className="avatar small-avatar">LO</div>
          </div>
        </header>
        <div className="content">
          <div className="eyebrow">
            <span className="live-dot" /> CRYPTOGRAPHIC POSTURE{" "}
            <span className="eyebrow-sep">/</span>{" "}
            {new Date()
              .toLocaleDateString("en-US", {
                month: "short",
                day: "2-digit",
                year: "numeric",
              })
              .toUpperCase()}
          </div>
          <div className="page-heading">
            <div>
              <h1>{page === "Overview" ? "Readiness overview" : page}</h1>
              <p>
                {page === "Overview"
                  ? "Understand your cryptographic exposure. Plan your transition with evidence."
                  : "Evidence-backed cryptographic inventory and migration planning."}
              </p>
            </div>
            <div className="heading-actions">
              <label className="button secondary">
                <Upload size={15} /> Import report
                <input
                  id="report-file"
                  type="file"
                  accept="application/json,.json"
                  hidden
                  onChange={(e) => importFile(e.target.files?.[0])}
                />
              </label>
              <button
                className="button primary"
                onClick={() =>
                  setToast(
                    "Run `pqscan repo ./your-repository --format json` to produce a real scan report.",
                  )
                }
              >
                <Plus size={16} /> New scan
              </button>
            </div>
          </div>
          {page === "Overview" && (
            <section className="metrics">
              <Metric
                label="CRYPTO ASSETS OBSERVED"
                value={scan ? String(findings.length) : "—"}
                note={
                  scan
                    ? `${scan.files_scanned.toLocaleString()} source files analyzed`
                    : "Import a scan report to begin"
                }
                icon={<Layers3 />}
              />
              <Metric
                label="QUANTUM-VULNERABLE"
                value={
                  scan
                    ? String(
                        findings.filter(
                          (f) => f.classification === "quantum-vulnerable",
                        ).length,
                      )
                    : "—"
                }
                note={
                  scan
                    ? "Confirmed API usage in source"
                    : "No scan evidence yet"
                }
                icon={<ShieldAlert />}
                tone="amber"
              />
              <Metric
                label="HYBRID TLS ENDPOINTS"
                value={
                  tls.length
                    ? String(
                        tls.filter(
                          (o) => o.classification === "hybrid negotiated",
                        ).length,
                      )
                    : "—"
                }
                note={
                  tls.length
                    ? `${tls.length} imported probe ${tls.length === 1 ? "observation" : "observations"}`
                    : "TLS probe data not imported"
                }
                icon={<LockKeyhole />}
                tone="violet"
              />
              <Metric
                label="MIGRATION READINESS"
                value="—"
                note="Requires assessed asset scope"
                icon={<Activity />}
                tone="green"
              />
            </section>
          )}
          {page === "Overview" && (
            <section className="grid-main">
              <article className="panel posture-panel">
                <div className="panel-head">
                  <div>
                    <div className="panel-title">Cryptographic posture</div>
                    <div className="panel-sub">
                      Evidence coverage across your inventory
                    </div>
                  </div>
                  <button
                    className="select"
                    onClick={() => setPage("Cryptographic assets")}
                  >
                    All assets <ChevronDown size={14} />
                  </button>
                </div>
                <div className="posture-body">
                  <div className="ring-wrap">
                    <div className="ring">
                      <div className="ring-center">
                        <b>{scan ? `${findings.length}` : "—"}</b>
                        <small>{scan ? "OBSERVED" : "NO DATA"}</small>
                      </div>
                    </div>
                    <div className="ring-label">
                      {scan ? "findings detected" : "Import scan evidence"}
                    </div>
                  </div>
                  <div className="legend">
                    <Legend
                      color="amber"
                      name="Quantum-vulnerable"
                      value={
                        scan
                          ? findings.filter(
                              (x) => x.classification === "quantum-vulnerable",
                            ).length
                          : "—"
                      }
                    />
                    <Legend
                      color="violet"
                      name="Post-quantum"
                      value={
                        scan
                          ? findings.filter(
                              (x) => x.classification === "post-quantum",
                            ).length
                          : "—"
                      }
                    />
                    <Legend
                      color="slate"
                      name="Unassessed / unknown"
                      value={scan ? "0" : "—"}
                    />
                    <div className="coverage">
                      <span>Scan coverage</span>
                      <b>
                        {scan ? `${scan.files_scanned} files` : "Not assessed"}
                      </b>
                    </div>
                  </div>
                </div>
                <div className="panel-foot">
                  <Shield size={14} />
                  <span>
                    Algorithm classification reflects observed API calls. It
                    does not certify runtime usage or overall readiness.
                  </span>
                </div>
              </article>
              <article className="panel activity-panel">
                <div className="panel-head">
                  <div>
                    <div className="panel-title">Migration priority</div>
                    <div className="panel-sub">
                      Business context required for scoring
                    </div>
                  </div>
                  <button
                    className="icon"
                    aria-label="Priority settings"
                    onClick={() => setPage("Settings")}
                  >
                    <Settings2 size={16} />
                  </button>
                </div>
                <div className="priority-empty">
                  <div className="empty-orbit">
                    <Activity size={22} />
                  </div>
                  <b>No assessed priorities yet</b>
                  <p>
                    Configure confidentiality lifetime, sensitivity and service
                    criticality to calculate a transparent migration order.
                  </p>
                  <button onClick={() => setPage("Exposure analysis")}>
                    Configure risk profile <ArrowRight size={14} />
                  </button>
                </div>
                <div className="panel-foot">
                  <span>Score is deterministic and based on your inputs</span>
                  <span className="info">i</span>
                </div>
              </article>
            </section>
          )}
          {page === "Overview" && (
            <section className="grid-lower">
              <article className="panel findings-panel">
                <div className="panel-head">
                  <div>
                    <div className="panel-title">
                      Observed cryptographic usage
                    </div>
                    <div className="panel-sub">
                      Source findings from imported scanner evidence
                    </div>
                  </div>
                  <div className="table-actions">
                    <button className="select" onClick={() => setSearch("")}>
                      <Filter size={14} /> Filter
                    </button>
                    <button
                      className="icon"
                      onClick={exportReport}
                      disabled={!scan}
                      aria-label="Export JSON"
                    >
                      <Download size={16} />
                    </button>
                  </div>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>ASSET / SOURCE</th>
                        <th>ALGORITHM</th>
                        <th>PURPOSE</th>
                        <th>CLASSIFICATION</th>
                        <th>CONFIDENCE</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      {filtered.slice(0, 6).map((f) => (
                        <tr key={f.id}>
                          <td>
                            <div className="asset-cell">
                              <div className="file-icon">
                                <FileCode2 size={15} />
                              </div>
                              <span>
                                <b>{f.path || f.asset}</b>
                                <small>
                                  Line {f.line} · {f.rule_id}
                                </small>
                              </span>
                            </div>
                          </td>
                          <td>
                            <code>{f.algorithm}</code>
                          </td>
                          <td>{f.purpose}</td>
                          <td>
                            <span
                              className={
                                "tag " +
                                (f.classification === "quantum-vulnerable"
                                  ? "tag-amber"
                                  : "tag-violet")
                              }
                            >
                              <i /> {f.classification.replaceAll("-", " ")}
                            </span>
                          </td>
                          <td>
                            <span className="confidence">
                              <span /> {f.confidence}
                            </span>
                          </td>
                          <td>
                            <button
                              className="row-open"
                              title={f.evidence}
                              onClick={() => setToast(f.evidence)}
                            >
                              <ArrowRight size={15} />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {!scan || filtered.length === 0 ? (
                    <div className="table-empty">
                      <div className="empty-file">
                        <FileJson size={20} />
                      </div>
                      <b>
                        {scan
                          ? "No matching findings"
                          : "No scan evidence available"}
                      </b>
                      <span>
                        {scan
                          ? "Try a different search query."
                          : "Scan a Go repository with pqscan, then import its JSON report."}
                      </span>
                      <div className="command">
                        <Terminal size={14} />
                        <code>pqscan repo ./application &gt; scan.json</code>
                        <button
                          title="Copy command"
                          onClick={() =>
                            navigator.clipboard?.writeText(
                              "pqscan repo ./application > scan.json",
                            )
                          }
                        >
                          <Command size={14} />
                        </button>
                      </div>
                      <label className="import-link">
                        Select report
                        <input
                          type="file"
                          accept="application/json,.json"
                          hidden
                          onChange={(e) => importFile(e.target.files?.[0])}
                        />
                      </label>
                    </div>
                  ) : null}
                </div>
                <div className="table-footer">
                  <span>
                    {scan
                      ? `Showing ${Math.min(filtered.length, 6)} of ${filtered.length} findings`
                      : "Waiting for imported evidence"}
                  </span>
                  {scan && (
                    <button onClick={() => setPage("Cryptographic assets")}>
                      View inventory <ArrowRight size={14} />
                    </button>
                  )}
                </div>
              </article>
              <article className="panel standards-panel">
                <div className="panel-head">
                  <div>
                    <div className="panel-title">Standards watch</div>
                    <div className="panel-sub">Reference registry</div>
                  </div>
                  <BookOpen size={16} className="muted-icon" />
                </div>
                <div className="standards-list">
                  <Standard
                    code="FIPS 203"
                    title="ML-KEM"
                    label="Key encapsulation"
                  />
                  <Standard
                    code="FIPS 204"
                    title="ML-DSA"
                    label="Digital signatures"
                  />
                  <Standard
                    code="FIPS 205"
                    title="SLH-DSA"
                    label="Digital signatures"
                  />
                  <Standard
                    code="RFC 10024"
                    title="Hybrid TLS 1.3"
                    label="Key agreement"
                  />
                </div>
                <button
                  className="standards-link"
                  onClick={() => setPage("Standards")}
                >
                  Explore standards registry <ArrowRight size={14} />
                </button>
                <div className="standards-note">
                  <BookOpen size={14} />
                  <span>
                    Recommendations link to standards. Applicability depends on
                    your protocol and policy.
                  </span>
                </div>
              </article>
            </section>
          )}
          <WorkspacePage
            page={page}
            scan={scan}
            findings={filtered}
            tls={tls}
            standards={registry.entries}
            profiles={profiles}
            setProfile={updateProfile}
            tasks={tasks}
            setTask={updateTask}
            onImport={importFile}
            onNotice={setToast}
          />
          <footer>
            <span>
              Quantum Readiness <i>·</i> Assessment data is based on observed
              evidence
            </span>
            <span>
              Scanner v{scan?.scanner_version ?? "—"} <i>·</i> Schema{" "}
              {scan?.schema_version ?? "1.0.0"}
            </span>
          </footer>
        </div>
      </main>
      {toast && (
        <div className="toast">
          <Check size={16} />
          {toast}
          <button onClick={() => setToast("")}>
            <X size={14} />
          </button>
        </div>
      )}
    </div>
  );
}
function Metric({
  label,
  value,
  note,
  icon,
  tone = "blue",
}: {
  label: string;
  value: string;
  note: string;
  icon: React.ReactNode;
  tone?: string;
}) {
  return (
    <article className="metric">
      <div className={"metric-icon " + tone}>{icon}</div>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value}</div>
      <div className="metric-note">
        <span>{note}</span>
      </div>
    </article>
  );
}
function Legend({
  color,
  name,
  value,
}: {
  color: string;
  name: string;
  value: string | number;
}) {
  return (
    <div className="legend-row">
      <i className={"legend-dot " + color} />
      <span>{name}</span>
      <b>{value}</b>
    </div>
  );
}
function Standard({
  code,
  title,
  label,
}: {
  code: string;
  title: string;
  label: string;
}) {
  return (
    <div className="standard-row">
      <div>
        <b>{title}</b>
        <small>{label}</small>
      </div>
      <span>
        {code}
        <ArrowDownRight size={13} />
      </span>
    </div>
  );
}
function More() {
  return (
    <button className="icon more" aria-label="Account options">
      <ChevronDown size={15} />
    </button>
  );
}
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
