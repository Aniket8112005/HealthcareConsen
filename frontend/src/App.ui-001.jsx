import { useEffect, useState } from "react";
import "./App.css";

const API = "http://127.0.0.1:8000";

async function apiCall(path, options = {}) {
  const response = await fetch(`${API}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  const data = await response.json().catch(() => ({}));
  return { response, data };
}

export default function App() {
  const [activePage, setActivePage] = useState("home");
  const [health, setHealth] = useState(null);
  const [recordId, setRecordId] = useState("");
  const [patientId, setPatientId] = useState("P001");
  const [reportText, setReportText] = useState("Synthetic demo result.");
  const [purpose, setPurpose] = useState("Treatment");
  const [expiry, setExpiry] = useState(24);
  const [audit, setAudit] = useState([]);
  const [notice, setNotice] = useState("");
  const [noticeType, setNoticeType] = useState("info");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState("");

  async function loadHealth() {
    try {
      const { data } = await apiCall("/api/health");
      setHealth(data);
    } catch {
      setHealth(null);
    }
  }

  async function loadAudit() {
    try {
      const { response, data } = await apiCall("/api/audit");
      if (response.ok) setAudit(data);
    } catch {
      // Keep the page usable if the API is temporarily unavailable.
    }
  }

  useEffect(() => {
    loadHealth();
    loadAudit();
  }, []);

  function showNotice(text, type = "info") {
    setNotice(text);
    setNoticeType(type);
  }

  async function createRecord(event) {
    event.preventDefault();
    setBusy("record");
    showNotice("Encrypting the synthetic record and registering its fingerprint…");

    try {
      const { response, data } = await apiCall("/api/records", {
        method: "POST",
        body: JSON.stringify({
          patient_id: patientId,
          resource: {
            resourceType: "DiagnosticReport",
            id: `R-${Date.now()}`,
            status: "final",
            code: { text: "Synthetic blood test report" },
            subject: { reference: `Patient/${patientId}` },
            conclusion: reportText,
          },
        }),
      });

      if (!response.ok) throw new Error(data.detail || "Could not create record");

      setRecordId(data.record_id);
      setResult(data);
      showNotice("Record encrypted and registered on the local blockchain.", "success");
      await loadAudit();
    } catch (error) {
      showNotice(error.message, "error");
    } finally {
      setBusy("");
    }
  }

  async function grantConsent(event) {
    event.preventDefault();
    setBusy("grant");
    showNotice("Submitting the consent transaction…");

    try {
      const { response, data } = await apiCall("/api/consents", {
        method: "POST",
        body: JSON.stringify({
          record_id: recordId,
          purpose,
          expires_in_hours: Number(expiry),
        }),
      });

      if (!response.ok) throw new Error(data.detail || "Could not grant consent");

      setResult(data);
      showNotice("Consent granted and recorded on the local blockchain.", "success");
      await loadAudit();
    } catch (error) {
      showNotice(error.message, "error");
    } finally {
      setBusy("");
    }
  }

  async function requestAccess() {
    setBusy("access");
    showNotice("Checking consent and record integrity…");

    try {
      const { response, data } = await apiCall("/api/access", {
        method: "POST",
        body: JSON.stringify({ record_id: recordId, purpose }),
      });

      setResult(data);

      if (response.status === 403) {
        showNotice("Access denied: there is no active consent.", "denied");
      } else if (!response.ok) {
        throw new Error(data.detail || "Access request failed");
      } else {
        showNotice("Access allowed. Integrity check passed.", "success");
      }

      await loadAudit();
    } catch (error) {
      showNotice(error.message, "error");
    } finally {
      setBusy("");
    }
  }

  async function revokeConsent() {
    setBusy("revoke");
    showNotice("Submitting the revocation transaction…");

    try {
      const { response, data } = await apiCall("/api/consents/revoke", {
        method: "POST",
        body: JSON.stringify({ record_id: recordId, purpose }),
      });

      if (!response.ok) throw new Error(data.detail || "Could not revoke consent");

      setResult(data);
      showNotice("Consent revoked. Future access requests should be denied.", "success");
      await loadAudit();
    } catch (error) {
      showNotice(error.message, "error");
    } finally {
      setBusy("");
    }
  }

  async function copyRecordId() {
    if (!recordId) return;
    await navigator.clipboard.writeText(recordId);
    showNotice("Record ID copied.", "success");
  }

  const chainOnline = health?.blockchain_connected;
  const navigation = [
    ["home", "Home"],
    ["create", "Create record"],
    ["permission", "Give permission"],
    ["access", "Access record"],
  ];

  const pageTitles = {
    create: ["Create a sample record", "Add fictional health information to begin the demo."],
    permission: ["Give or remove permission", "Choose which record a doctor may access, for what reason, and for how long."],
    access: ["Check record access", "See whether the doctor has permission to view the selected record."],
  };

  return (
    <main className="page">
      <header className="topbar">
        <button className="brand" onClick={() => setActivePage("home")} aria-label="CareLedger home">
          <span className="brand-mark" aria-hidden="true">+</span>
          <span>CareLedger</span>
        </button>
        <div className={`connection ${chainOnline ? "online" : "offline"}`}>
          <span className="status-dot" />
          {chainOnline ? "Demo blockchain connected" : "Blockchain unavailable"}
        </div>
      </header>

      <nav className="main-nav" aria-label="Main menu">
        {navigation.map(([id, label]) => (
          <button key={id} className={activePage === id ? "nav-link active" : "nav-link"}
            onClick={() => setActivePage(id)} aria-current={activePage === id ? "page" : undefined}>
            {label}
          </button>
        ))}
      </nav>

      {notice && (
        <div className={`notice ${noticeType}`} role="status">
          {notice}
        </div>
      )}

      {activePage === "home" ? (
        <>
          <section className="home-hero">
            <div className="home-copy">
              <p className="eyebrow">HEALTHCARE CONSENT · BLOCKCHAIN DEMO</p>
              <h1>Your records.<br /><span>Your permission.</span></h1>
              <p className="hero-copy">A simple demonstration of how a patient can control record access, how a doctor requests it, and how each decision can be reviewed.</p>
              <button className="primary home-cta" onClick={() => setActivePage("create")}>Start with a sample record <span aria-hidden="true">→</span></button>
            </div>
            <aside className="home-summary">
              <div className="summary-icon">✳</div>
              <p className="eyebrow">HOW IT WORKS</p>
              <h2>Access is checked before a record is shown.</h2>
              <p>The sample record stays encrypted. Permission and verification activity are recorded for this local demo.</p>
              <div className="summary-status"><span className="status-dot" />{chainOnline ? "Demo system is ready" : "Start the local services to begin"}</div>
            </aside>
          </section>

          <div className="demo-note home-warning"><strong>Sample data only</strong><span>This student prototype is not for real medical information.</span></div>

          <section className="home-steps" aria-label="Project workflow">
            <button className="home-step" onClick={() => setActivePage("create")}><span>01</span><div><strong>Create record</strong><small>Save a fictional health report.</small></div><b>→</b></button>
            <button className="home-step" onClick={() => setActivePage("permission")}><span>02</span><div><strong>Give permission</strong><small>Choose the purpose and time limit.</small></div><b>→</b></button>
            <button className="home-step" onClick={() => setActivePage("access")}><span>03</span><div><strong>Check access</strong><small>See whether the doctor is allowed.</small></div><b>→</b></button>
          </section>
          <AuditSection audit={audit} loadAudit={loadAudit} />
        </>
      ) : (
        <section className="task-page">
          <div className="task-heading"><p className="eyebrow">CARELEDGER · DEMO WORKFLOW</p><h1>{pageTitles[activePage][0]}</h1><p>{pageTitles[activePage][1]}</p></div>
          {activePage === "create" && <article className="card task-card">
            <div className="step">PATIENT · SAMPLE DATA</div><h2>Record details</h2>
            <p className="card-copy">Enter fictional details. The demo encrypts this record and saves a fingerprint for later verification.</p>
            <form onSubmit={createRecord}>
              <label>Sample patient ID<input value={patientId} onChange={(event) => setPatientId(event.target.value)} required /></label>
              <label>Sample report result<textarea value={reportText} onChange={(event) => setReportText(event.target.value)} rows="4" required /></label>
              <button className="primary" disabled={busy !== ""}>{busy === "record" ? "Saving sample…" : "Save sample record"}</button>
            </form>
            {recordId && <div className="record-id"><span>Saved record ID · use this on the permission page</span><code>{recordId}</code><button className="copy-button" onClick={copyRecordId} type="button">Copy ID</button></div>}
          </article>}
          {activePage === "permission" && <article className="card task-card">
            <div className="step">PATIENT · ACCESS PERMISSION</div><h2>Choose access rules</h2>
            <p className="card-copy">Allow the demo doctor to access one record for a specific reason and time period. You can remove permission later.</p>
            <form onSubmit={grantConsent}>
              <label>Record ID<input value={recordId} onChange={(event) => setRecordId(event.target.value)} placeholder="Create a record first, or paste its ID" required /></label>
              <div className="form-row"><label>Reason for access<select value={purpose} onChange={(event) => setPurpose(event.target.value)}><option value="Treatment">Treatment</option><option value="Research">Research</option></select></label><label>Permission lasts (hours)<input type="number" min="1" max="720" value={expiry} onChange={(event) => setExpiry(event.target.value)} required /></label></div>
              <button className="primary" disabled={busy !== "" || !recordId}>{busy === "grant" ? "Saving permission…" : "Allow doctor access"}</button>
            </form>
            <button className="secondary danger" onClick={revokeConsent} disabled={busy !== "" || !recordId}>{busy === "revoke" ? "Removing permission…" : "Remove permission"}</button>
          </article>}
          {activePage === "access" && <article className="card task-card">
            <div className="step">DOCTOR · ACCESS CHECK</div><h2>Check permission before viewing</h2>
            <p className="card-copy">The demo checks whether permission is active for this record and reason. If allowed, it verifies and displays the sample report.</p>
            <label>Record ID<input value={recordId} onChange={(event) => setRecordId(event.target.value)} placeholder="Create a record first, or paste its ID" required /></label>
            <label>Reason for access<select value={purpose} onChange={(event) => setPurpose(event.target.value)}><option value="Treatment">Treatment</option><option value="Research">Research</option></select></label>
            <div className="doctor-box"><span>Demo provider identity</span><code>{health?.contract_address ? "Local test account" : "Waiting for service…"}</code></div>
            <button className="primary" onClick={requestAccess} disabled={busy !== "" || !recordId}>{busy === "access" ? "Checking permission…" : "Check record access"}</button>
            {result && <div className="result-box"><div className="result-title">Latest result · technical details</div><pre>{JSON.stringify(result, null, 2)}</pre></div>}
          </article>}
        </section>
      )}

      {activePage !== "home" && <div className="task-bottom"><button className="secondary" onClick={() => setActivePage("home")}>← Back to home</button><button className="text-link" onClick={() => setActivePage({ create: "permission", permission: "access", access: "home" }[activePage])}>{activePage === "access" ? "Finish and return home" : "Continue to next step →"}</button></div>}

      <footer>CareLedger · Student prototype · Local test blockchain · Sample data only</footer>
    </main>
  );
}

function AuditSection({ audit, loadAudit }) {
  return <section className="audit-section">
        <div className="section-heading">
          <div>
            <p className="eyebrow">TRANSPARENCY</p>
            <h2>Recent activity</h2>
          </div>
          <button className="secondary refresh" onClick={loadAudit}>Refresh</button>
        </div>

        {audit.length === 0 ? (
          <div className="empty">No activity yet. Save a sample record to see the history here.</div>
        ) : (
          <div className="audit-list">
            {audit.map((entry) => (
              <article className="audit-item" key={entry.id}>
                <span className={`audit-icon ${entry.allowed ? "pass" : "blocked"}`}>
                  {entry.allowed ? "✓" : "!"}
                </span>
                <div className="audit-main">
                  <strong>{entry.action.replaceAll("_", " ")}</strong>
                  <span>{entry.reason}</span>
                </div>
                <time>{new Date(entry.created_at).toLocaleString()}</time>
                <code title={entry.transaction_hash || "No blockchain transaction"}>
                  {entry.transaction_hash
                    ? `${entry.transaction_hash.slice(0, 10)}…`
                    : "Local log"}
                </code>
              </article>
            ))}
          </div>
        )}
      </section>;
}
