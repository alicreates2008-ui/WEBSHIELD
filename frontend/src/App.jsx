import { useState } from "react";
import "./App.css";

const API_BASE =
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

function App() {
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");

  async function handleScan(event) {
    event.preventDefault();

    const target = domain.trim();

    if (!target) {
      setError("Please enter a website domain.");
      return;
    }

    setLoading(true);
    setError("");
    setReport(null);

    try {
      const response = await fetch(
        `${API_BASE}/scan/security-score?domain=${encodeURIComponent(target)}`
      );

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || "The scan could not be completed.");
      }

      setReport(result);
    } catch (err) {
      setError(
        err.message || "Unable to connect to WEBSHIELD API."
      );
    } finally {
      setLoading(false);
    }
  }

  const scoreData = report?.security_score;
  const score = scoreData?.score;
  const ssl = report?.ssl;
  const headers = report?.http_headers?.headers || [];
  const findings = scoreData?.findings || [];

  const sslLabel = ssl?.certificate_valid
    ? "Valid"
    : ssl?.status === "certificate_error"
      ? "Certificate Issue"
      : ssl?.status === "connection_error"
        ? "Unavailable"
        : "Not Verified";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">W</div>
          <div>
            <h2>WEBSHIELD</h2>
            <span>Website Security</span>
          </div>
        </div>

        <div className="nav-label">MENU</div>

        <div className="nav-item active">
          <span>◫</span> Dashboard
        </div>

        <div className="nav-item">
          <span>⌕</span> Website Scanner
        </div>

        <div className="nav-item">
          <span>◈</span> Security Reports
        </div>

        <div className="sidebar-bottom">
          <div className="protection">
            <span className="online-dot"></span>
            API Connection
            <strong>Ready</strong>
          </div>
          <p>WEBSHIELD v1.0</p>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace /</span>
            <strong> Dashboard</strong>
          </div>
          <div className="user-chip">Security Assessment</div>
        </header>

        <section className="welcome">
          <div>
            <span className="eyebrow">WEBSITE SECURITY PLATFORM</span>
            <h1>Security Dashboard</h1>
            <p>
              Scan your website and understand its security posture
              with real-time security checks.
            </p>
          </div>
          <div className="shield-art">⬡</div>
        </section>

        <section className="scan-panel">
          <div className="section-heading">
            <div>
              <h2>Website Security Scan</h2>
              <p>Enter a public website domain to start an assessment.</p>
            </div>
            <span className="passive-tag">● Passive Scan</span>
          </div>

          <form className="scan-form" onSubmit={handleScan}>
            <div className="domain-input">
              <span>⌕</span>
              <input
                type="text"
                placeholder="example.com"
                value={domain}
                onChange={(event) => setDomain(event.target.value)}
              />
            </div>

            <button type="submit" disabled={loading}>
              {loading ? "Scanning..." : "Scan Website →"}
            </button>
          </form>

          {error && <div className="error-message">{error}</div>}

          <div className="scan-note">
            Only scan websites you own or have permission to assess.
          </div>
        </section>

        {report && (
          <section className="results">
            <div className="results-heading">
              <div>
                <span className="eyebrow">ASSESSMENT RESULTS</span>
                <h2>{report.domain}</h2>
              </div>
              <span className="result-tag">Scan completed</span>
            </div>

            <div className="overview-grid">
              <div className="result-card score-card">
                <span className="card-label">SECURITY SCORE</span>

                <div
                  className="score-ring"
                  style={{
                    background: `conic-gradient(#2864e8 ${
                      score ?? 0
                    }%, #e9eef7 0)`,
                  }}
                >
                  <div className="score-inner">
                    <strong>{score ?? "N/A"}</strong>
                    <span>/ 100</span>
                  </div>
                </div>

                <h3>{scoreData.rating}</h3>
                <p>{scoreData.coverage}% assessment coverage</p>
              </div>

              <div className="result-card">
                <span className="card-label">SSL CERTIFICATE</span>
                <div className="metric-value">{sslLabel}</div>
                <p>
                  {ssl?.certificate?.days_remaining !== undefined
                    ? `${ssl.certificate.days_remaining} days remaining`
                    : "Certificate expiry unavailable"}
                </p>
                <div className="metric-divider"></div>
                <span className="small-label">HOSTNAME VERIFICATION</span>
                <strong>
                  {ssl?.hostname_verified === true
                    ? "Verified"
                    : ssl?.hostname_verified === false
                      ? "Not Verified"
                      : "Unknown"}
                </strong>
              </div>

              <div className="result-card">
                <span className="card-label">TLS PROTOCOL</span>
                <div className="metric-value">
                  {ssl?.protocol || "Unavailable"}
                </div>
                <p>Secure connection protocol</p>
                <div className="metric-divider"></div>
                <span className="small-label">SCAN COVERAGE</span>
                <strong>{scoreData.coverage}%</strong>
              </div>
            </div>

            <div className="result-card summary-card">
              <h3>Security Assessment</h3>
              <p>{scoreData.summary}</p>
            </div>

            <div className="result-card headers-card">
              <div className="section-heading">
                <div>
                  <h3>HTTP Security Headers</h3>
                  <p>Results from the website response.</p>
                </div>
                <span className="count-tag">
                  {headers.length} checks
                </span>
              </div>

              {headers.map((item) => (
                <div className="header-row" key={item.header}>
                  <div>
                    <strong>{item.name}</strong>
                    <span>{item.what_this_means}</span>
                  </div>
                  <span
                    className={`status-pill ${item.result.toLowerCase()}`}
                  >
                    {item.result}
                  </span>
                </div>
              ))}
            </div>

            <div className="result-card findings-card">
              <h3>Security Findings</h3>

              {findings.length > 0 ? (
                findings.map((finding, index) => (
                  <div className="finding-row" key={index}>
                    <span className="finding-icon">!</span>
                    {finding}
                  </div>
                ))
              ) : (
                <p>No issues were reported by the completed checks.</p>
              )}
            </div>
          </section>
        )}

        {!report && (
          <section className="empty-state">
            <div className="empty-icon">⬡</div>
            <h3>Your security overview starts here</h3>
            <p>
              Enter a domain above to view its security score,
              SSL certificate and HTTP security-header assessment.
            </p>
          </section>
        )}

        <footer>
          WEBSHIELD © 2026 · Website Security Assessment Platform
        </footer>
      </main>
    </div>
  );
}

export default App;