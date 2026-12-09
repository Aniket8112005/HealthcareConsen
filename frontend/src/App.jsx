import { useEffect, useState } from "react";
import { BrowserProvider, Contract, hexlify, keccak256, toUtf8Bytes } from "ethers";
import "./App.css";

const API = "http://127.0.0.1:8000";
const PATIENT_CONSENT_ABI = [
  "function registerRecord(bytes32 recordId, bytes32 fingerprint)",
  "function grantConsent(bytes32 recordId, address doctor, bytes32 purpose, uint64 expiresAt)",
  "function revokeConsent(bytes32 recordId, address doctor, bytes32 purpose)",
  "function requestAccess(bytes32 recordId, bytes32 purpose) returns (bool allowed)",
];

async function apiCall(path, options = {}) {
  const token = sessionStorage.getItem("careledger-token");

  const response = await fetch(`${API}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(options.headers || {}),
    },
  });

  const data = await response.json().catch(() => ({}));
  return { response, data };
}

function clearStoredSession() {
  sessionStorage.removeItem("careledger-token");
  sessionStorage.removeItem("careledger-username");
  sessionStorage.removeItem("careledger-role");
  sessionStorage.removeItem("careledger-wallet-address");
  sessionStorage.removeItem("careledger-patient-id");
}

export default function App() {
  const [activePage, setActivePage] = useState("home");
  const [health, setHealth] = useState(null);
  const [walletAddress, setWalletAddress] = useState("");
  const [walletChainId, setWalletChainId] = useState(null);
  const [records, setRecords] = useState([]);
  const [recordId, setRecordId] = useState("");
  const [patientId, setPatientId] = useState("P001");
  const [selectedDoctorAddress, setSelectedDoctorAddress] = useState("");
  const [reportText, setReportText] = useState("Synthetic demo result.");
  const [purpose, setPurpose] = useState("Treatment");
  const [expiry, setExpiry] = useState(24);
  const [audit, setAudit] = useState([]);
  const [consentStatus, setConsentStatus] = useState(null);
  const [notice, setNotice] = useState("");
  const [noticeType, setNoticeType] = useState("info");
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState("");
  const [session, setSession] = useState(() => {
  const token = sessionStorage.getItem("careledger-token");
  const username = sessionStorage.getItem("careledger-username");
  const role = sessionStorage.getItem("careledger-role");
  const walletAddress = sessionStorage.getItem("careledger-wallet-address");
  const patientId = sessionStorage.getItem("careledger-patient-id");
  return token && username && role && walletAddress
    ? { username, role, walletAddress, patientId }
    : null;
});
const [loginUsername, setLoginUsername] = useState("patient");
const [loginPassword, setLoginPassword] = useState("");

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

  async function loadRecords() {
    try {
      const { response, data } = await apiCall("/api/records");
      if (response.ok && Array.isArray(data)) setRecords(data);
    } catch {
      // The demo can still be used by pasting a record ID if the API is offline.
    }
  }

 useEffect(() => {
  loadHealth();
}, []);

useEffect(() => {
  const ethereum = window.ethereum;
  const expectedWallet = sessionStorage.getItem("careledger-wallet-address");
  if (!ethereum || !expectedWallet) return;

  ethereum.request({ method: "eth_accounts" }).then(async (accounts) => {
    const chainIdHex = await ethereum.request({ method: "eth_chainId" });
    const chainId = Number.parseInt(chainIdHex, 16);
    const currentWallet = accounts?.[0] || "";

    if (
      !currentWallet ||
      currentWallet.toLowerCase() !== expectedWallet.toLowerCase() ||
      chainId !== 31337
    ) {
      clearStoredSession();
      window.location.reload();
      return;
    }

    setWalletAddress(currentWallet);
    setWalletChainId(chainId);
  }).catch(() => {
    clearStoredSession();
    window.location.reload();
  });
}, []);

useEffect(() => {
  if (!selectedDoctorAddress && health?.doctors?.length) {
    setSelectedDoctorAddress(health.doctors[0].address);
  }
}, [health, selectedDoctorAddress]);

useEffect(() => {
  const ethereum = window.ethereum;
  if (!ethereum?.on) return undefined;

  const handleAccountsChanged = (accounts) => {
    const activeWallet = sessionStorage.getItem("careledger-wallet-address");
    const selectedWallet = accounts?.[0] || "";

    if (activeWallet && selectedWallet.toLowerCase() !== activeWallet.toLowerCase()) {
      clearStoredSession();
      window.location.reload();
      return;
    }

    setWalletAddress(selectedWallet);
  };
  const handleChainChanged = (chainIdHex) => {
    const chainId = Number.parseInt(chainIdHex, 16);
    setWalletChainId(chainId);

    if (sessionStorage.getItem("careledger-token") && chainId !== 31337) {
      clearStoredSession();
      window.location.reload();
    }
  };

  ethereum.on("accountsChanged", handleAccountsChanged);
  ethereum.on("chainChanged", handleChainChanged);

  return () => {
    ethereum.removeListener?.("accountsChanged", handleAccountsChanged);
    ethereum.removeListener?.("chainChanged", handleChainChanged);
  };
}, []);

useEffect(() => {
  if (!session) return;

  loadAudit();

  if (session.role === "patient") {
    loadRecords();
  }
}, [session]);

useEffect(() => {
  if (session?.patientId) setPatientId(session.patientId);
}, [session]);

  function showNotice(text, type = "info") {
    setNotice(text);
    setNoticeType(type);
  }

  async function connectWallet() {
    try {
      if (!window.ethereum) {
        throw new Error("MetaMask was not found in this browser.");
      }

      setBusy("wallet");
      const accounts = await window.ethereum.request({
        method: "eth_requestAccounts",
      });
      const chainIdHex = await window.ethereum.request({
        method: "eth_chainId",
      });
      const chainId = Number.parseInt(chainIdHex, 16);

      if (!accounts.length) {
        throw new Error("MetaMask did not return an account.");
      }

      setWalletAddress(accounts[0]);
      setWalletChainId(chainId);

      showNotice(
        chainId === 31337
          ? "MetaMask connected to Hardhat Local. Registration, consent, and access transactions use your wallet; the backend still encrypts and checks records."
          : `MetaMask connected, but the network chain ID is ${chainId}; expected 31337 for Hardhat Local.`,
        chainId === 31337 ? "success" : "error"
      );
    } catch (error) {
      showNotice(error.message || "Could not connect to MetaMask.", "error");
    } finally {
      setBusy("");
    }
  }

  async function getPatientSigner() {
    if (!window.ethereum) {
      throw new Error("MetaMask was not found in this browser.");
    }

    const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    const chainIdHex = await window.ethereum.request({ method: "eth_chainId" });
    const chainId = Number.parseInt(chainIdHex, 16);
    const expectedPatient = session?.walletAddress;

    if (chainId !== 31337) {
      throw new Error("Switch MetaMask to Hardhat Local (chain ID 31337) first.");
    }
    if (!accounts.length) {
      throw new Error("MetaMask did not return an account.");
    }
    if (!expectedPatient || accounts[0].toLowerCase() !== expectedPatient.toLowerCase()) {
      throw new Error("Select the same enrolled patient wallet you used to sign in.");
    }

    setWalletAddress(accounts[0]);
    setWalletChainId(chainId);
    const provider = new BrowserProvider(window.ethereum);
    return provider.getSigner(accounts[0]);
  }

  async function getDoctorSigner() {
    if (!window.ethereum) {
      throw new Error("MetaMask was not found in this browser.");
    }

    const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    const chainIdHex = await window.ethereum.request({ method: "eth_chainId" });
    const chainId = Number.parseInt(chainIdHex, 16);
    const expectedDoctor = session?.walletAddress;

    if (chainId !== 31337) {
      throw new Error("Switch MetaMask to Hardhat Local (chain ID 31337) first.");
    }
    if (!accounts.length) {
      throw new Error("MetaMask did not return an account.");
    }
    if (!expectedDoctor || accounts[0].toLowerCase() !== expectedDoctor.toLowerCase()) {
      throw new Error("Select the same enrolled doctor wallet you used to sign in.");
    }

    setWalletAddress(accounts[0]);
    setWalletChainId(chainId);
    const provider = new BrowserProvider(window.ethereum);
    return provider.getSigner(accounts[0]);
  }

  async function login(event) {
  event.preventDefault();
  setBusy("login");

  try {
    const { response, data } = await apiCall("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: loginUsername,
        password: loginPassword,
      }),
    });

    if (!response.ok) {
      const detail = data.detail;

      const message = Array.isArray(detail)
        ? detail
            .map((item) => {
              const field = Array.isArray(item.loc) ? item.loc.join(".") : "request";
              return `${field}: ${item.msg || "Invalid value"}`;
            })
            .join("; ")
        : typeof detail === "string"
          ? detail
          : JSON.stringify(detail);

      throw new Error(message || "Sign-in failed");
    }

    sessionStorage.setItem("careledger-token", data.access_token);
    sessionStorage.setItem("careledger-username", data.username);
    sessionStorage.setItem("careledger-role", data.role);
    sessionStorage.setItem("careledger-wallet-address", data.wallet_address);
    if (data.patient_id) sessionStorage.setItem("careledger-patient-id", data.patient_id);
    else sessionStorage.removeItem("careledger-patient-id");

    setSession({ username: data.username, role: data.role, walletAddress: data.wallet_address, patientId: data.patient_id });
    if (data.patient_id) setPatientId(data.patient_id);
    setLoginPassword("");
    showNotice(`Signed in as ${data.username} (${data.role}).`, "success");
  } catch (error) {
    showNotice(error.message, "error");
  } finally {
    setBusy("");
  }
}

async function walletLogin() {
  if (!window.ethereum) {
    showNotice("MetaMask was not found in this browser. Install or enable it, then reload this page.", "error");
    return;
  }

  setBusy("wallet-login");
  try {
    const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    const chainIdHex = await window.ethereum.request({ method: "eth_chainId" });
    const chainId = Number.parseInt(chainIdHex, 16);
    if (!accounts.length) throw new Error("MetaMask did not return an account.");
    if (chainId !== 31337) throw new Error("Switch MetaMask to Hardhat Local (chain ID 31337) before signing in.");

    const address = accounts[0];
    const challengeResult = await apiCall("/api/auth/challenge", {
      method: "POST",
      body: JSON.stringify({ address }),
    });
    if (!challengeResult.response.ok) {
      throw new Error(challengeResult.data.detail || "Could not start wallet sign-in.");
    }

    const message = challengeResult.data.message;
    const signature = await window.ethereum.request({
      method: "personal_sign",
      params: [hexlify(toUtf8Bytes(message)), address],
    });
    const verifyResult = await apiCall("/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ address, message, signature }),
    });
    if (!verifyResult.response.ok) {
      throw new Error(verifyResult.data.detail || "Wallet sign-in could not be verified.");
    }

    const data = verifyResult.data;
    sessionStorage.setItem("careledger-token", data.access_token);
    sessionStorage.setItem("careledger-username", data.username);
    sessionStorage.setItem("careledger-role", data.role);
    sessionStorage.setItem("careledger-wallet-address", data.wallet_address);
    if (data.patient_id) sessionStorage.setItem("careledger-patient-id", data.patient_id);
    else sessionStorage.removeItem("careledger-patient-id");
    setWalletAddress(address);
    setWalletChainId(chainId);
    setSession({ username: data.username, role: data.role, walletAddress: data.wallet_address, patientId: data.patient_id });
    if (data.patient_id) setPatientId(data.patient_id);
    setLoginPassword("");
    showNotice(`Signed in as ${data.username} (${data.role}).`, "success");
  } catch (error) {
    showNotice(
      error.code === 4001 ? "Wallet signature was cancelled." : (error.message || "Wallet sign-in failed."),
      "error"
    );
  } finally {
    setBusy("");
  }
}

async function logout() {
  clearStoredSession();

  setSession(null);
  setRecordId("");
  setRecords([]);
  setAudit([]);
  setConsentStatus(null);
  setResult(null);
  setWalletAddress("");
  setWalletChainId(null);
  setActivePage("home");
  showNotice("");

  if (!window.ethereum?.request) return;

  try {
    await window.ethereum.request({
      method: "wallet_revokePermissions",
      params: [{ eth_accounts: {} }],
    });
    showNotice("Signed out of CareLedger and disconnected MetaMask from this site.", "success");
  } catch {
    showNotice(
      "Signed out of CareLedger. This wallet could not revoke the site permission in-app; disconnect localhost:5173 in the wallet’s site permissions if you also want to remove it there.",
      "info"
    );
  }
}

  async function createRecord(event) {
    event.preventDefault();
    setBusy("record");
    showNotice("Encrypting the synthetic record…");

    try {
      const signer = await getPatientSigner();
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

      const writeContract = new Contract(
        health.contract_address,
        PATIENT_CONSENT_ABI,
        signer
      );
      showNotice("Review and confirm record registration in MetaMask…");
      const tx = await writeContract.registerRecord(data.record_id, data.fingerprint);
      showNotice(`Registration transaction sent: ${tx.hash}. Waiting for confirmation…`);
      const receipt = await tx.wait();
      if (receipt.status !== 1) throw new Error("The registration transaction failed on-chain.");

      const { response: confirmResponse, data: confirmData } = await apiCall(
        "/api/records/confirm",
        {
          method: "POST",
          body: JSON.stringify({ record_id: data.record_id, transaction_hash: tx.hash }),
        }
      );
      if (!confirmResponse.ok) {
        throw new Error(
          `Wallet transaction confirmed (${tx.hash}), but the backend could not finalize the record: ${confirmData.detail || "confirmation failed"}`
        );
      }

      setRecordId(data.record_id);
      setConsentStatus(null);
      setResult({ ...data, ...confirmData });
      showNotice("Record encrypted and registered by your MetaMask wallet.", "success");
      await loadAudit();
      await loadRecords();
    } catch (error) {
      showNotice(error.message, "error");
    } finally {
      setBusy("");
    }
  }

  async function grantConsent(event) {
    event.preventDefault();
    setBusy("grant");
    showNotice("Preparing the consent transaction…");

    try {
      const signer = await getPatientSigner();
      const { response, data } = await apiCall("/api/consents", {
        method: "POST",
        body: JSON.stringify({
          record_id: recordId,
          purpose,
          doctor_address: selectedDoctorAddress,
          expires_in_hours: Number(expiry),
        }),
      });

      if (!response.ok) throw new Error(data.detail || "Could not grant consent");

      const writeContract = new Contract(
        health.contract_address,
        PATIENT_CONSENT_ABI,
        signer
      );
      const purposeHash = keccak256(toUtf8Bytes(purpose.trim()));
      showNotice("Review and confirm the consent transaction in MetaMask…");
      const tx = await writeContract.grantConsent(
        data.record_id,
        data.doctor,
        purposeHash,
        data.expires_at
      );
      showNotice(`Consent transaction sent: ${tx.hash}. Waiting for confirmation…`);
      const receipt = await tx.wait();
      if (receipt.status !== 1) throw new Error("The consent transaction failed on-chain.");

      setResult({ ...data, status: "granted", transaction_hash: tx.hash });
      setConsentStatus({ status: "active", is_active: true, expires_at: data.expires_at });
      showNotice("Consent granted by your MetaMask wallet and recorded on-chain.", "success");
      await loadAudit();
    } catch (error) {
      showNotice(error.message, "error");
    } finally {
      setBusy("");
    }
  }

  async function requestAccess() {
    setBusy("access");
    showNotice("Preparing the doctor access request…");

    try {
      const signer = await getDoctorSigner();
      const writeContract = new Contract(
        health.contract_address,
        PATIENT_CONSENT_ABI,
        signer
      );
      const purposeHash = keccak256(toUtf8Bytes(purpose.trim()));
      showNotice("Review and confirm the access request in MetaMask…");
      const tx = await writeContract.requestAccess(recordId, purposeHash);
      showNotice(`Access transaction sent: ${tx.hash}. Waiting for confirmation…`);
      const receipt = await tx.wait();
      if (receipt.status !== 1) throw new Error("The access transaction failed on-chain.");

      const { response, data } = await apiCall("/api/access", {
        method: "POST",
        body: JSON.stringify({ record_id: recordId, purpose, transaction_hash: tx.hash }),
      });

      setResult(data);

      if (response.status === 403) {
        showNotice("Access denied: there is no active consent. The denied request is recorded on-chain.", "denied");
      } else if (!response.ok) {
        throw new Error(data.detail || "Access request failed");
      } else {
        showNotice("Access allowed. Your wallet request was confirmed and record integrity passed.", "success");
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
    showNotice("Preparing the revocation transaction…");

    try {
      const signer = await getPatientSigner();
      const { response, data } = await apiCall("/api/consents/revoke", {
        method: "POST",
        body: JSON.stringify({ record_id: recordId, purpose, doctor_address: selectedDoctorAddress }),
      });

      if (!response.ok) throw new Error(data.detail || "Could not revoke consent");

      const writeContract = new Contract(
        health.contract_address,
        PATIENT_CONSENT_ABI,
        signer
      );
      const purposeHash = keccak256(toUtf8Bytes(purpose.trim()));
      showNotice("Review and confirm the revocation transaction in MetaMask…");
      const tx = await writeContract.revokeConsent(
        data.record_id,
        data.doctor,
        purposeHash
      );
      showNotice(`Revocation transaction sent: ${tx.hash}. Waiting for confirmation…`);
      const receipt = await tx.wait();
      if (receipt.status !== 1) throw new Error("The revocation transaction failed on-chain.");

      setResult({ ...data, status: "revoked", transaction_hash: tx.hash });
      setConsentStatus({ status: "revoked", is_active: false, expires_at: null });
      showNotice("Consent revoked by your MetaMask wallet. Future access should be denied.", "success");
      await loadAudit();
    } catch (error) {
      showNotice(error.message, "error");
    } finally {
      setBusy("");
    }
  }

  async function loadConsentStatus() {
    if (!recordId) {
      showNotice("Create or enter a record ID first.", "error");
      return;
    }

    setBusy("status");
    try {
      const query = new URLSearchParams({ record_id: recordId, purpose, doctor_address: selectedDoctorAddress });
      const { response, data } = await apiCall(`/api/consents/status?${query}`);
      if (!response.ok) throw new Error(data.detail || "Could not check permission status");
      setConsentStatus(data);
      const messages = {
        active: "Permission is active for this record and purpose.",
        expired: "Permission has expired. The provider cannot access this record.",
        revoked: "Permission was revoked. The provider cannot access this record.",
        not_granted: "No permission has been granted for this record and purpose.",
      };
      showNotice(messages[data.status] || "Permission status updated.", data.is_active ? "success" : "info");
    } catch (error) {
      setConsentStatus(null);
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
  const activityStats = {
    total: audit.length,
    allowed: audit.filter((entry) => entry.action === "access_allowed").length,
    blocked: audit.filter((entry) => entry.action === "access_denied").length,
  };

  if (!session) {
  return (
    <main className="page">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">+</span>
          <span>CareLedger</span>
        </div>
      </header>

      <section className="task-page">
        <div className="task-heading">
          <p className="eyebrow">LOCAL RESEARCH PROTOTYPE</p>
          <h1>Sign in to CareLedger</h1>
          <p>Sign in with an enrolled patient or doctor wallet.</p>
        </div>

        <article className="card task-card">
          <button
            className="primary"
            type="button"
            onClick={walletLogin}
            disabled={busy === "wallet-login"}
          >
            {busy === "wallet-login" ? "Waiting for MetaMask…" : "Sign in with MetaMask"}
          </button>
          <p className="card-copy">Choose an enrolled wallet in MetaMask. Sign-in requests a message signature only; it does not send a transaction.</p>

          <details className="demo-login">
            <summary>Use demo password instead</summary>
          <form onSubmit={login}>
            <label>
              Demo account
              <select
                value={loginUsername}
                onChange={(event) => setLoginUsername(event.target.value)}
                required
              >
                <option value="patient">Patient</option>
                <option value="doctor">Doctor</option>
              </select>
            </label>

            <label>
              Demo password
              <input
                type="password"
                value={loginPassword}
                onChange={(event) => setLoginPassword(event.target.value)}
                autoComplete="current-password"
                required
              />
            </label>

            <button className="primary" type="submit" disabled={busy === "login"}>
              {busy === "login" ? "Signing in…" : "Login"}
            </button>
          </form>
          </details>

          {notice && (
            <div className={`notice ${noticeType}`} role="status">
              {notice}
            </div>
          )}

        </article>
      </section>

      <footer>CareLedger · Student prototype · Synthetic data only</footer>
    </main>
  );
}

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
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
        <button
          className="secondary"
          type="button"
          onClick={connectWallet}
          disabled={busy === "wallet"}
          title={walletChainId === 31337 ? "Connected to Hardhat Local" : "Connect to MetaMask"}
        >
          {busy === "wallet"
            ? "Connecting…"
            : walletAddress
              ? `Wallet ${session.walletAddress.slice(0, 0)}…${session.walletAddress.slice(-6)}`
              : "Connect MetaMask"}
        </button>
         <span>{session.username}({session.role})</span>
        <button className="secondary" type="button" onClick={logout}>
          Log out
        </button>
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
              <p className="eyebrow">HEALTHCARE CONSENT · PROJECT DEMO</p>
              <h1>Health records,<br /><span>shared with permission.</span></h1>
              <p className="hero-copy">CareLedger demonstrates how a patient can give a doctor time-limited access to a record, how that access is checked, and how decisions are recorded for review.</p>
              <button className="primary home-cta" onClick={() => setActivePage("create")}>Start with a sample record <span aria-hidden="true">→</span></button>
            </div>
            <aside className="home-summary">
              <div className="summary-icon">✳</div>
              <p className="eyebrow">HOW IT WORKS</p>
              <h2>The patient decides who can access the record.</h2>
              <p>Permission is limited by purpose and expiry. The demo checks it before releasing the encrypted sample to the provider.</p>
              <div className="summary-rule"><span>01</span><div><strong>Patient permission</strong><small>Grant or revoke access at any time.</small></div></div>
              <div className="summary-rule"><span>02</span><div><strong>Provider check</strong><small>Access requires active permission.</small></div></div>
              <div className="summary-status"><span className="status-dot" />{chainOnline ? "Local demo system is ready" : "Start the local services to begin"}</div>
            </aside>
          </section>

          <div className="demo-note home-warning"><strong>Sample data only</strong><span>This student prototype is not for real medical information.</span></div>

          <section className="home-metrics" aria-label="Activity summary">
            <article><span>Activity events</span><strong>{activityStats.total}</strong><small>Recorded for this local demo</small></article>
            <article><span>Access allowed</span><strong>{activityStats.allowed}</strong><small>Requests with active permission</small></article>
            <article><span>Access blocked</span><strong>{activityStats.blocked}</strong><small>Requests without permission</small></article>
            <article><span>Network</span><strong className="network-value">{chainOnline ? "Connected" : "Offline"}</strong><small>{health?.chain_id ? `Local chain · ${health.chain_id}` : "Local development network"}</small></article>
          </section>

          <section className="home-workflow-section">
            <div className="home-section-heading"><div><p className="eyebrow">THREE SIMPLE STEPS</p><h2>Try the workflow</h2></div><p>Use the menu or choose a step below. Your record ID carries through the pages.</p></div>
            <div className="home-steps" aria-label="Project workflow">
            <button className="home-step" onClick={() => setActivePage("create")}><span>01</span><div><strong>Create record</strong><small>Save a fictional health report.</small></div><b>→</b></button>
            <button className="home-step" onClick={() => setActivePage("permission")}><span>02</span><div><strong>Give permission</strong><small>Choose the purpose and time limit.</small></div><b>→</b></button>
            <button className="home-step" onClick={() => setActivePage("access")}><span>03</span><div><strong>Check access</strong><small>See whether the doctor is allowed.</small></div><b>→</b></button>
            </div>
          </section>

          <section className="saved-records-section">
            <div className="home-section-heading"><div><p className="eyebrow">CURRENT LOCAL CHAIN</p><h2>Saved sample records</h2></div><button className="secondary refresh" onClick={loadRecords}>Refresh list</button></div>
            {records.length === 0 ? <div className="empty">No records are registered on the current chain yet. Create a sample record to see it here.</div> :
              <div className="saved-record-list">{records.map((record) => (
                <article className="saved-record" key={record.record_id}>
                  <div className="saved-record-mark">R</div>
                  <div className="saved-record-main"><strong>Patient {record.patient_id} · {record.resource_type}</strong><code>{record.record_id}</code><small>Created {new Date(record.created_at).toLocaleString()}</small></div>
                  <div className="saved-record-actions"><button className="secondary" onClick={() => { setRecordId(record.record_id); setConsentStatus(null); setActivePage("permission"); }}>Give permission</button><button className="text-link" onClick={() => { setRecordId(record.record_id); setActivePage("access"); }}>Check access →</button></div>
                </article>
              ))}</div>}
          </section>

          <section className="data-explainer">
            <div className="home-section-heading"><div><p className="eyebrow">WHERE INFORMATION GOES</p><h2>Blockchain and record storage</h2></div><p>The blockchain is used for verification and consent history, not for storing the readable report.</p></div>
            <div className="data-cards">
              <article><span className="data-icon">⌂</span><div><h3>Encrypted record · off-chain</h3><p>The sample health report is encrypted and stored by the local API. It is decrypted only after the access check passes.</p></div><span className="data-tag">PRIVATE STORAGE</span></article>
              <article><span className="data-icon chain-icon">⛓</span><div><h3>Permission and fingerprint · on-chain</h3><p>The local blockchain records consent decisions and a fingerprint used to check that the report has not changed.</p></div><span className="data-tag">VERIFIABLE LOG</span></article>
            </div>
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
              <label>Assigned sample patient ID<input value={session.patientId || patientId} readOnly required /></label>
              <label>Sample report result<textarea value={reportText} onChange={(event) => setReportText(event.target.value)} rows="4" required /></label>
              <button className="primary" disabled={busy !== ""}>{busy === "record" ? "Saving sample…" : "Save sample record"}</button>
            </form>
            {recordId && <div className="record-id"><span>Saved record ID · use this on the permission page</span><code>{recordId}</code><button className="copy-button" onClick={copyRecordId} type="button">Copy ID</button></div>}
          </article>}
          {activePage === "permission" && <article className="card task-card">
            <div className="step">PATIENT · ACCESS PERMISSION</div><h2>Choose access rules</h2>
            <p className="card-copy">Allow the demo doctor to access one record for a specific reason and time period. You can remove permission later.</p>
            <form onSubmit={grantConsent}>
              <label>Record ID<input value={recordId} onChange={(event) => { setRecordId(event.target.value); setConsentStatus(null); }} placeholder="Create a record first, or paste its ID" required /></label>
              <label>Doctor to authorize<select value={selectedDoctorAddress} onChange={(event) => { setSelectedDoctorAddress(event.target.value); setConsentStatus(null); }} required><option value="" disabled>Select an enrolled doctor</option>{(health?.doctors || []).map((doctor) => <option key={doctor.address} value={doctor.address}>{doctor.username} · {doctor.address.slice(0, 6)}…{doctor.address.slice(-4)}</option>)}</select></label>
              <div className="form-row"><label>Reason for access<select value={purpose} onChange={(event) => { setPurpose(event.target.value); setConsentStatus(null); }}><option value="Treatment">Treatment</option><option value="Research">Research</option></select></label><label>Permission lasts (hours)<input type="number" min="1" max="720" value={expiry} onChange={(event) => setExpiry(event.target.value)} required /></label></div>
              <button className="primary" disabled={busy !== "" || !recordId || !selectedDoctorAddress}>{busy === "grant" ? "Saving permission…" : "Allow doctor access"}</button>
            </form>
            <button className="secondary danger" onClick={revokeConsent} disabled={busy !== "" || !recordId}>{busy === "revoke" ? "Removing permission…" : "Remove permission"}</button>
            <div className="consent-status-card">
              <div className="consent-status-heading"><div><span className="step">LIVE PERMISSION</span><h3>Current status</h3></div><button className="secondary status-refresh" onClick={loadConsentStatus} disabled={busy !== "" || !recordId}>{busy === "status" ? "Checking…" : "Check status"}</button></div>
              {consentStatus ? <div className={`consent-state ${consentStatus.status}`}><span className="consent-state-dot"/><div><strong>{({ active: "Active", expired: "Expired", revoked: "Revoked", not_granted: "Not granted" })[consentStatus.status] || "Unknown"}</strong><small>{consentStatus.status === "active" && consentStatus.expires_at ? `Expires ${new Date(consentStatus.expires_at * 1000).toLocaleString()}` : consentStatus.status === "expired" && consentStatus.expires_at ? `Expired ${new Date(consentStatus.expires_at * 1000).toLocaleString()}` : consentStatus.status === "revoked" ? "The patient removed this permission." : "No matching permission was found."}</small></div></div> : <p className="status-placeholder">Select a record and click “Check status” to read the latest on-chain decision.</p>}
            </div>
          </article>}
          {activePage === "access" && <article className="card task-card">
            <div className="step">DOCTOR · ACCESS CHECK</div><h2>Check permission before viewing</h2>
            <p className="card-copy">The demo checks whether permission is active for this record and reason. If allowed, it verifies and displays the sample report.</p>
            <label>Record ID<input value={recordId} onChange={(event) => setRecordId(event.target.value)} placeholder="Create a record first, or paste its ID" required /></label>
            <label>Reason for access<select value={purpose} onChange={(event) => setPurpose(event.target.value)}><option value="Treatment">Treatment</option><option value="Research">Research</option></select></label>
            <div className="doctor-box"><span>Signed-in doctor wallet</span><code>{session.walletAddress || "Wallet address unavailable"}</code></div>
            <button className="primary" onClick={requestAccess} disabled={busy !== "" || !recordId}>{busy === "access" ? "Checking permission…" : "Check record access"}</button>
            {result?.record && (
              <section className="clinical-result">
                <div className="clinical-result-header">
                  <span className="access-badge">Access allowed</span>
                  <h3>Health report</h3>
                  <p>Permission is active and the record integrity check passed.</p>
                </div>

                <div className="clinical-grid">
                  <div>
                    <span>Patient</span>
                    <strong>
                      {result.record.subject?.reference?.split("/").pop() || "Sample patient"}
                    </strong>
                  </div>
                  <div>
                    <span>Report</span>
                    <strong>{result.record.code?.text || "Health report"}</strong>
                  </div>
                  <div>
                    <span>Record type</span>
                    <strong>
                      {result.record.resourceType?.replace(/([A-Z])/g, " $1").trim() || "Report"}
                    </strong>
                  </div>
                  <div>
                    <span>Status</span>
                    <strong>
                      {result.record.status
                        ? result.record.status.charAt(0).toUpperCase() +
                          result.record.status.slice(1)
                        : "Not specified"}
                    </strong>
                  </div>
                </div>

                <div className="clinical-conclusion">
                  <span>Conclusion</span>
                  <p>{result.record.conclusion || "No conclusion provided."}</p>
                </div>

                <details className="technical-details">
                  <summary>Technical audit details</summary>
                  <p>Access transaction hash</p>
                  <code>{result.transaction_hash || "No transaction hash returned"}</code>
                </details>
              </section>
            )}

            {result?.detail && (
              <div className="denied-result">
                <strong>Access denied</strong>
                <p>{result.detail}</p>
              </div>
            )}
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
