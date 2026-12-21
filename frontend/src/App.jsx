import { useState, useEffect, useRef } from "react";
import "./App.css";

const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

const NGINX_SNIPPETS = {
  hdr_csp: `add_header Content-Security-Policy "default-src 'self';" always;`,
  hdr_hsts: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`,
  hdr_xfo: `add_header X-Frame-Options "DENY" always;`,
  hdr_xcto: `add_header X-Content-Type-Options "nosniff" always;`,
  banner_disclosure: `server_tokens off;\nproxy_hide_header X-Powered-By;`,
};

function getGrade(score) {
  if (score >= 90) return "A+";
  if (score >= 80) return "A";
  if (score >= 70) return "B+";
  if (score >= 60) return "B";
  if (score >= 50) return "C";
  if (score >= 40) return "D";
  return "F";
}

export default function App() {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [activeScan, setActiveScan] = useState(null);
  const [history, setHistory] = useState([]);
  const inputRef = useRef(null);
  const pollRef = useRef(null);

  async function loadHistory() {
    try {
      const res = await fetch(`${API_BASE}/scans`);
      const data = await res.json();
      setHistory(data.scans || []);
    } catch {
      // ignore initial history load error
    }
  }

  useEffect(() => {
    loadHistory();
    return () => clearTimeout(pollRef.current);
  }, []);

  async function fetchScan(scanId) {
    try {
      const res = await fetch(`${API_BASE}/scans/${scanId}`);
      if (!res.ok) return;
      const data = await res.json();

      if (data.job_state === "queued" || data.job_state === "running") {
        setActiveScan((prev) => ({
          ...(prev || {}),
          id: scanId,
          job_state: data.job_state,
        }));
        pollRef.current = setTimeout(() => fetchScan(scanId), 2000);
      } else {
        setActiveScan(data);
        if (data.error) setError(data.error);
        setScanning(false);
        loadHistory();
      }
    } catch {
      setError("Network error contacting API.");
      setScanning(false);
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setScanning(true);
    clearTimeout(pollRef.current);

    try {
      const res = await fetch(`${API_BASE}/scans`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || "Scan rejected.");
        setScanning(false);
        return;
      }
      setActiveScan({
        id: data.scan_id || data.id,
        url: data.url,
        job_state: data.job_state,
      });
      fetchScan(data.scan_id || data.id);
    } catch {
      setError("Network error contacting API.");
      setScanning(false);
    }
  }

  function applyQuickUrl(val) {
    setUrl(val);
    inputRef.current?.focus();
  }

  // Handle both flat report payloads and Celery-wrapped { report: {...} } payloads
  const report = activeScan?.report || activeScan;
  const score = report?.score ?? 0;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const totalLen = 251.2;
  const dashOffset = totalLen * (1 - clamped / 100);
  const gaugeColor = clamped >= 70 ? "#2f6f55" : clamped >= 40 ? "#a87628" : "#b8423a";

  const cov = report?.coverage || { evaluated: 0, total: 0 };
  const findings = report?.findings || report?.checks || [];
  const passed = findings.filter((f) => f.status === "pass");
  const failed = findings.filter((f) => f.status !== "pass");

  return (
    <>
      <div className="disclaimer">
        <strong>Disclaimer:</strong> Only scan websites you own. This tool performs passive analysis only.
      </div>

      <section className="hero">
        <h1 className="brand">
          VulnScan <span>Lite</span>
        </h1>
        <p className="subtitle">Passive, non-destructive web security scanner</p>

        <form className="search-shell" onSubmit={handleSubmit}>
          <svg
            className="globe-icon"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
          >
            <circle cx="12" cy="12" r="10" />
            <path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
          </svg>
          <input
            ref={inputRef}
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Paste website URL (e.g. https://example.com)"
            required
          />
          <button type="submit" className="scan-btn" disabled={scanning}>
            {scanning ? "Scanning..." : "Scan URL"}
          </button>
        </form>

        <div className="quick-actions">
          <div className="quick-title">Quick Actions</div>
          <a className="quick-link" onClick={() => applyQuickUrl("https://example.com")}>
            https://example.com
          </a>
          <a className="quick-link" onClick={() => applyQuickUrl("https://www.python.org")}>
            https://www.python.org
          </a>
          <a className="quick-link" onClick={() => applyQuickUrl("http://127.0.0.1:8000")}>
            Test SSRF Block — http://127.0.0.1:8000
          </a>
        </div>

        {error && <div className="error-box">{error}</div>}
      </section>

      <div className="results-wrap">
        <main>
          {activeScan && (
            <div className="card">
              <div className="report-top">
                <div className="gauge-box">
                  <svg className="gauge-svg" viewBox="0 0 200 115">
                    <path
                      d="M 20 100 A 80 80 0 0 1 180 100"
                      fill="none"
                      stroke="#ddd8ce"
                      strokeWidth="16"
                      strokeLinecap="round"
                    />
                    <path
                      d="M 20 100 A 80 80 0 0 1 180 100"
                      fill="none"
                      stroke={gaugeColor}
                      strokeWidth="16"
                      strokeLinecap="round"
                      strokeDasharray={totalLen}
                      strokeDashoffset={dashOffset}
                    />
                    <text
                      x="100"
                      y="92"
                      textAnchor="middle"
                      fontSize="26"
                      fontWeight="800"
                      fill="#2c2a26"
                    >
                      {activeScan.job_state === "completed" ? clamped : "-"}
                    </text>
                  </svg>
                  <div className="gauge-grade">
                    Grade: {activeScan.job_state === "completed" ? getGrade(clamped) : "-"}
                  </div>
                </div>

                <div>
                  <div className="summary-grid">
                    <div className="metric">
                      <div className="metric-label">Score</div>
                      <div className="metric-val">
                        {activeScan.job_state === "completed" ? `${clamped} / 100` : "-"}
                      </div>
                    </div>
                    <div className="metric">
                      <div className="metric-label">Coverage</div>
                      <div className="metric-val">
                        {cov.evaluated} / {cov.total}
                      </div>
                    </div>
                    <div className="metric">
                      <div className="metric-label">Job State</div>
                      <div className="metric-val">{activeScan.job_state}</div>
                    </div>
                  </div>
                  <div className="report-meta-row">
                    <div style={{ fontSize: "0.82rem", color: "var(--muted)" }}>
                      Target: {activeScan.url || report?.url} ({activeScan.id})
                    </div>
                    <button
                      type="button"
                      className="print-btn"
                      onClick={() => window.print()}
                    >
                      Download / Print PDF
                    </button>
                  </div>
                </div>
              </div>

              <div className="section-title">Passed Checks</div>
              <table>
                <thead>
                  <tr>
                    <th>Check</th>
                    <th>Status</th>
                    <th>Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {passed.length === 0 ? (
                    <tr>
                      <td colSpan={3} style={{ color: "var(--muted)" }}>
                        No passed checks for this scan.
                      </td>
                    </tr>
                  ) : (
                    passed.map((f) => {
                      const id = f.check_id || f.id;
                      return (
                        <tr key={id}>
                          <td>
                            <strong>{id}</strong>
                          </td>
                          <td>
                            <span className="badge badge-pass">pass</span>
                          </td>
                          <td>{f.evidence}</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>

              <div className="section-title">Failed &amp; Needs Attention</div>
              <table>
                <thead>
                  <tr>
                    <th>Check</th>
                    <th>Status</th>
                    <th>Evidence &amp; How to Fix</th>
                  </tr>
                </thead>
                <tbody>
                  {failed.length === 0 ? (
                    <tr>
                      <td colSpan={3} style={{ color: "var(--muted)" }}>
                        No failed checks.
                      </td>
                    </tr>
                  ) : (
                    failed.map((f) => {
                      const id = f.check_id || f.id;
                      const snippet = NGINX_SNIPPETS[id];
                      return (
                        <tr key={id}>
                          <td>
                            <strong>{id}</strong>
                          </td>
                          <td>
                            <span className={`badge badge-${f.status}`}>{f.status}</span>
                          </td>
                          <td>
                            <div>{f.evidence}</div>
                            {f.remediation && (
                              <div style={{ color: "var(--muted)", marginTop: "0.25rem" }}>
                                Fix: {f.remediation}
                              </div>
                            )}
                            {snippet && <pre className="snippet">{snippet}</pre>}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          )}
        </main>

        <aside>
          <div className="card">
            <div className="section-title" style={{ marginTop: 0 }}>
              Recent Scans
            </div>
            {history.length === 0 ? (
              <div style={{ fontSize: "0.85rem", color: "var(--muted)" }}>
                No scans yet.
              </div>
            ) : (
              history.map((item) => (
                <div
                  key={item.id}
                  className="history-item"
                  onClick={() => fetchScan(item.id)}
                >
                  <div className="history-url">{item.url}</div>
                  <div className="history-meta">
                    {item.job_state} • Score: {item.score ?? "-"}
                  </div>
                </div>
              ))
            )}
          </div>
        </aside>
      </div>
    </>
  );
}