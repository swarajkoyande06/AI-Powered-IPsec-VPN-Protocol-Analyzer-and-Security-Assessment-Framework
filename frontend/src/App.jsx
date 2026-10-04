import { useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  FileSearch,
  FileUp,
  History,
  Home,
  Info,
  LockKeyhole,
  Network,
  Shield,
  Upload,
  X,
  Zap,
} from "lucide-react";

import "./App.css";

const API_BASE_URL = "http://localhost:8000";

const PAGE_TITLES = {
  overview: "Overview",
  upload: "Analyze a capture",
  analysis: "Analysis results",
  history: "History",
};

function App() {
  const [page, setPage] = useState("overview");
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [stage, setStage] = useState("idle"); // idle | uploading | analyzing
  const [analysisResult, setAnalysisResult] = useState(null);
  const [error, setError] = useState("");
  const fileInputRef = useRef(null);

  const isAnalyzing = stage !== "idle";

  const handleFile = (file) => {
    if (!file) return;
    const name = file.name.toLowerCase();
    if (!name.endsWith(".pcap") && !name.endsWith(".pcapng")) {
      setError("That file type isn't supported. Choose a .pcap or .pcapng capture.");
      setSelectedFile(null);
      return;
    }
    setError("");
    setSelectedFile(file);
  };

  const handleDrop = (event) => {
    event.preventDefault();
    setDragActive(false);
    handleFile(event.dataTransfer.files?.[0]);
  };

  const removeFile = () => {
    if (isAnalyzing) return;
    setSelectedFile(null);
    setError("");
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const startAnalysis = async () => {
    if (!selectedFile || isAnalyzing) return;
    try {
      setError("");
      setStage("uploading");

      const formData = new FormData();
      formData.append("file", selectedFile);

      const uploadResponse = await fetch(`${API_BASE_URL}/api/analysis/upload`, {
        method: "POST",
        body: formData,
      });
      if (!uploadResponse.ok) {
        const data = await uploadResponse.json().catch(() => ({}));
        throw new Error(data.detail || "The capture could not be uploaded.");
      }
      const uploadData = await uploadResponse.json();

      setStage("analyzing");
      const analysisResponse = await fetch(
        `${API_BASE_URL}/api/analysis/analyze/${uploadData.analysis_id}`,
        { method: "POST" }
      );
      if (!analysisResponse.ok) {
        const data = await analysisResponse.json().catch(() => ({}));
        throw new Error(data.detail || "The capture could not be analyzed.");
      }

      setAnalysisResult(await analysisResponse.json());
      setSelectedFile(null);
      setPage("analysis");
    } catch (err) {
      setError(
        err instanceof TypeError
          ? `Can't reach the analyzer at ${API_BASE_URL}. Start the backend and try again.`
          : err.message || "Something went wrong during analysis."
      );
    } finally {
      setStage("idle");
    }
  };

  const openUploadPage = () => {
    if (isAnalyzing) return;
    setPage("upload");
    setError("");
  };

  const openAnalysisPage = () => {
    if (analysisResult) setPage("analysis");
    else setError("There are no results yet. Analyze a capture first.");
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <h1>IPSecGuard</h1>
            <span>IPsec traffic analyzer</span>
          </div>
        </div>

        <nav className="navigation" aria-label="Main">
          <NavItem icon={<Home size={18} />} label="Overview" active={page === "overview"} onClick={() => setPage("overview")} />
          <NavItem icon={<Upload size={18} />} label="Analyze" active={page === "upload"} onClick={openUploadPage} />
          <NavItem icon={<BarChart3 size={18} />} label="Results" active={page === "analysis"} onClick={openAnalysisPage} />
          <NavItem icon={<History size={18} />} label="History" active={page === "history"} onClick={() => setPage("history")} />
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status" role="status">
            <span className={`status-dot ${isAnalyzing ? "busy" : ""}`} />
            <div>
              <strong>{isAnalyzing ? "Working" : "Ready"}</strong>
              <small>
                {stage === "uploading"
                  ? "Uploading capture"
                  : stage === "analyzing"
                    ? "Reading packets"
                    : "Waiting for a capture"}
              </small>
            </div>
          </div>
          <div className="version">SIH 26160 · v1.0</div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <h2>{PAGE_TITLES[page]}</h2>
          <button className="upload-button" onClick={openUploadPage} disabled={isAnalyzing}>
            <Upload size={16} />
            {isAnalyzing ? "Analyzing…" : "Analyze capture"}
          </button>
        </header>

        {error && (
          <div className="global-error" role="alert">
            <AlertTriangle size={17} />
            <span>{error}</span>
            <button onClick={() => setError("")} aria-label="Dismiss error">
              <X size={15} />
            </button>
          </div>
        )}

        {page === "overview" && (
          <OverviewPage
            result={analysisResult}
            onAnalyze={openUploadPage}
            onViewAnalysis={openAnalysisPage}
          />
        )}
        {page === "analysis" && (
          <Dashboard result={analysisResult} onAnalyze={openUploadPage} />
        )}
        {page === "upload" && (
          <UploadPage
            selectedFile={selectedFile}
            dragActive={dragActive}
            setDragActive={setDragActive}
            handleDrop={handleDrop}
            handleFile={handleFile}
            removeFile={removeFile}
            fileInputRef={fileInputRef}
            startAnalysis={startAnalysis}
            stage={stage}
          />
        )}
        {page === "history" && <HistoryPage />}
      </main>
    </div>
  );
}

/* =========================================================
   DASHBOARD (shared by Overview and Results)
========================================================= */

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function Dashboard({ result, onAnalyze }) {
  const [filter, setFilter] = useState("ALL");

  const analysis = result?.analysis;
  const security = analysis?.security_assessment;
  const packet = analysis?.packet_analysis;
  const ike = analysis?.ike_analysis;
  const esp = analysis?.esp_analysis;

  const findings = useMemo(() => {
    const list = security?.findings || [];
    return [...list].sort(
      (a, b) =>
        rank(a.severity) - rank(b.severity)
    );
  }, [security]);

  const counts = useMemo(() => {
    const c = {};
    findings.forEach((f) => {
      const key = String(f.severity || "INFO").toUpperCase();
      c[key] = (c[key] || 0) + 1;
    });
    return c;
  }, [findings]);

  if (!result) {
    return (
      <section className="content">
        <div className="empty-page card">
          <div className="empty-icon">
            <FileSearch size={28} />
          </div>
          <h3>No results yet</h3>
          <p>
            Upload a .pcap or .pcapng file to see which IKE and ESP protections
            the VPN uses, how strong they are, and what to fix.
          </p>
          <button className="primary-action" onClick={onAnalyze}>
            <Upload size={17} />
            Analyze a capture
          </button>
          <small>Packet contents are never decrypted.</small>
        </div>
      </section>
    );
  }

  const visible =
    filter === "ALL"
      ? findings
      : findings.filter((f) => String(f.severity || "INFO").toUpperCase() === filter);
  const shown = visible;
  const flows = analysis.esp_features?.flows_total ?? esp?.unique_spis?.length ?? 0;

  return (
    <section className="content">
      <div className="hero-row">
        <div>
          <h3 className="file-title">{getOriginalFilename(result.filename)}</h3>
          <p className="muted">
            Analysis {result.analysis_id?.slice(0, 8)} ·{" "}
            {packet?.packet_counts?.total ?? "—"} packets read
          </p>
        </div>
        <button className="text-button" onClick={onAnalyze}>
          Analyze another capture
        </button>
      </div>

      <div className="verdict card">
        <ScoreGauge score={security?.security_score} label={security?.score_label} />
        <div className="verdict-body">
          <p className="verdict-label">Security rating</p>
          <h3 className={`verdict-title ${getScoreClass(security?.score_label)}`}>
            {security?.score_label || "Not assessed"}
          </h3>
          <p className="muted">
            {findings.length
              ? `${findings.length} finding${findings.length === 1 ? "" : "s"}. Risk score ${security?.risk_score ?? "—"}.`
              : "No findings were returned for this capture."}
          </p>
          <div className="sev-counts">
            {SEVERITY_ORDER.filter((s) => counts[s]).map((s) => (
              <span key={s} className={`sev-chip sev-${s.toLowerCase()}`}>
                <b>{counts[s]}</b> {s.toLowerCase()}
              </span>
            ))}
          </div>
        </div>
        <dl className="protocols">
          <ProtocolItem label="IKE" value={ike?.ike_versions?.join(", ") || "Not seen"} on={Boolean(ike?.ike_versions?.length)} />
          <ProtocolItem
            label="ESP"
            value={packet?.protocols?.esp_detected ? `${esp?.packet_count ?? 0} packets` : "Not seen"}
            on={packet?.protocols?.esp_detected}
          />
          <ProtocolItem label="AH" value={packet?.protocols?.ah_detected ? "Seen" : "Not seen"} on={packet?.protocols?.ah_detected} />
          <ProtocolItem label="NAT-T" value={ike?.nat_t_detected ? "Seen" : "Not seen"} on={ike?.nat_t_detected} />
        </dl>
      </div>

      <div className="section-header">
        <h3>Negotiated algorithms</h3>
        <p className="muted">What the two VPN peers agreed to use.</p>
      </div>
      <div className="crypto-grid">
        <CryptoCard
          icon={<LockKeyhole size={18} />}
          title="Encryption"
          value={security?.encryption?.name || "Not determined"}
          detail={security?.encryption?.key_length ? `${security.encryption.key_length}-bit key` : "Key length not visible"}
          strength={security?.encryption?.strength}
        />
        <CryptoCard
          icon={<Zap size={18} />}
          title="Pseudo-random function"
          value={security?.prf?.name || "Not determined"}
          detail={security?.prf?.security_notes || "No notes available"}
          strength={security?.prf?.strength}
        />
        <CryptoCard
          icon={<Network size={18} />}
          title="Key exchange"
          value={security?.dh_group?.name || "Not determined"}
          detail={security?.dh_group?.security_notes || "No notes available"}
          strength={security?.dh_group?.strength}
        />
      </div>

      <div className="section-header findings-header">
        <div>
          <h3>Findings</h3>
          <p className="muted">Sorted by severity, most urgent first.</p>
        </div>
        {findings.length > 0 && (
          <div className="filters" role="group" aria-label="Filter findings by severity">
            <FilterButton active={filter === "ALL"} onClick={() => setFilter("ALL")}>
              All {findings.length}
            </FilterButton>
            {SEVERITY_ORDER.filter((s) => counts[s]).map((s) => (
              <FilterButton key={s} active={filter === s} onClick={() => setFilter(s)}>
                {s.toLowerCase()} {counts[s]}
              </FilterButton>
            ))}
          </div>
        )}
      </div>
      <div className="findings-grid">
        {shown.length ? (
          shown.map((f, i) => <Finding key={`${f.category || "f"}-${f.title}-${i}`} finding={f} />)
        ) : (
          <Finding type="info" title="No findings" description="The analyzer reported nothing for this view." />
        )}
      </div>

      <div className="bottom-grid">
        <div className="card">
          <div className="card-heading">
            <h4>ESP traffic</h4>
            <Activity size={18} />
          </div>
          <div className="stats-grid">
            <MiniStat value={flows} label="Flows" />
            <MiniStat value={esp?.packet_count ?? 0} label="ESP packets" />
            <MiniStat value={`${esp?.packet_size_statistics?.average ?? 0} B`} label="Average size" />
            <MiniStat value={esp?.unique_spis?.length ?? 0} label="SPIs" />
          </div>
        </div>

        <div className="card inference-card">
          <div className="card-heading">
            <h4>Cipher inferred from traffic</h4>
            <FileSearch size={18} />
          </div>
          <div className="inference-result">
            <InferenceBadge status={getInferenceStatus(result)} />
            <strong>{getInferenceConfidence(result)}% confidence</strong>
            <p>{getInferenceReason(result)}</p>
          </div>
        </div>
      </div>

      {security?.undetermined_parameters?.length > 0 && (
        <>
          <div className="section-header">
            <h3>Could not be determined</h3>
            <p className="muted">These settings aren't visible in the capture.</p>
          </div>
          <div className="findings-grid">
            {security.undetermined_parameters.map((item, i) => (
              <Finding
                key={`${item.parameter}-${i}`}
                type="warning"
                title={formatParameterName(item.parameter)}
                description={item.reason || `Status: ${item.status || "not determined"}`}
              />
            ))}
          </div>
        </>
      )}
    </section>
  );
}


/* =========================================================
   OVERVIEW (landing page, different from full Results)
========================================================= */

function OverviewPage({ result, onAnalyze, onViewAnalysis }) {
  const analysis = result?.analysis;
  const security = analysis?.security_assessment;
  const esp = analysis?.esp_analysis;
  const findings = security?.findings || [];

  const urgent = findings
    .filter((f) => rank(f.severity) <= 2)
    .sort((a, b) => rank(a.severity) - rank(b.severity));
  const fixFirst = urgent.slice(0, 2);
  const flows = analysis?.esp_features?.flows_total ?? esp?.unique_spis?.length ?? 0;

  const steps = [
    { title: "Upload a capture", text: "Choose a .pcap or .pcapng file that contains an IKE handshake and ESP traffic." },
    { title: "We read the VPN setup", text: "IKE proposals, encryption, key exchange and rekeying are extracted without decrypting data." },
    { title: "Get a rating and fixes", text: "You receive a score out of 100 and a list of what to change, most urgent first." },
  ];

  return (
    <section className="content">
      {result ? (
        <div className="latest card">
          <ScoreGauge score={security?.security_score} label={security?.score_label} />
          <div className="latest-body">
            <p className="verdict-label">Latest analysis</p>
            <h3 className="file-title">{getOriginalFilename(result.filename)}</h3>
            <p className={`latest-rating ${getScoreClass(security?.score_label)}`}>
              {security?.score_label || "Not assessed"}
            </p>
            <div className="latest-actions">
              <button className="primary-action" onClick={onViewAnalysis}>
                <BarChart3 size={17} />
                Open full results
              </button>
              <button className="text-button" onClick={onAnalyze}>Analyze another capture</button>
            </div>
          </div>
        </div>
      ) : (
        <div className="welcome card">
          <div>
            <h3>Check how secure a VPN really is</h3>
            <p className="muted">
              Upload a packet capture and IPSecGuard rates the IPsec setup,
              flags weak algorithms, and tells you what to fix.
            </p>
            <button className="primary-action" onClick={onAnalyze}>
              <Upload size={17} />
              Analyze a capture
            </button>
          </div>
          <div className="welcome-art" aria-hidden="true">
            <Shield size={64} />
          </div>
        </div>
      )}

      {result && (
        <>
          <div className="glance">
            <GlanceTile
              tone={urgent.length ? "bad" : "good"}
              value={urgent.length}
              label={urgent.length ? "Issues to fix" : "No urgent issues"}
            />
            <GlanceTile value={findings.length} label="Total findings" />
            <GlanceTile value={flows} label="ESP flows" />
            <GlanceTile value={`${getInferenceConfidence(result)}%`} label="Cipher inference confidence" />
          </div>

          <div className="section-header">
            <h3>Fix first</h3>
            <p className="muted">The most serious problems found in this capture.</p>
          </div>
          <div className="findings-grid">
            {fixFirst.length ? (
              fixFirst.map((f, i) => <Finding key={`${f.title}-${i}`} finding={f} />)
            ) : (
              <Finding type="success" title="Nothing urgent" description="No high or medium severity findings were reported. Open the full results to review informational notes." />
            )}
          </div>
          {urgent.length > fixFirst.length && (
            <button className="text-button more" onClick={onViewAnalysis}>
              See all {urgent.length} issues
            </button>
          )}
        </>
      )}

      <div className="section-header">
        <h3>How it works</h3>
      </div>
      <ol className="how">
        {steps.map((st, i) => (
          <li key={st.title} className="card">
            <span className="how-n">{i + 1}</span>
            <strong>{st.title}</strong>
            <p>{st.text}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}

function GlanceTile({ value, label, tone }) {
  return (
    <div className={`glance-tile card ${tone ? `glance-${tone}` : ""}`}>
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

/* =========================================================
   UPLOAD PAGE
========================================================= */

function UploadPage({
  selectedFile, dragActive, setDragActive, handleDrop, handleFile,
  removeFile, fileInputRef, startAnalysis, stage,
}) {
  const isAnalyzing = stage !== "idle";
  const steps = [
    { id: "uploading", label: "Upload capture" },
    { id: "analyzing", label: "Read IKE and ESP packets" },
    { id: "done", label: "Score the configuration" },
  ];
  const activeIndex = stage === "uploading" ? 0 : stage === "analyzing" ? 1 : -1;

  return (
    <section className="content upload-page">
      <div className="page-intro">
        <h3>Upload a network capture</h3>
        <p className="muted">
          IPSecGuard reads the IKE handshake and ESP traffic in your capture,
          then rates the VPN's encryption, key exchange and rekeying.
        </p>
      </div>

      <div
        className={`upload-zone ${dragActive ? "drag-active" : ""} ${isAnalyzing ? "upload-disabled" : ""}`}
        role="button"
        tabIndex={isAnalyzing ? -1 : 0}
        aria-label="Choose a capture file"
        onDragOver={(e) => { e.preventDefault(); if (!isAnalyzing) setDragActive(true); }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => { if (!isAnalyzing) handleDrop(e); }}
        onClick={() => { if (!isAnalyzing) fileInputRef.current?.click(); }}
        onKeyDown={(e) => {
          if (!isAnalyzing && (e.key === "Enter" || e.key === " ")) {
            e.preventDefault();
            fileInputRef.current?.click();
          }
        }}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept=".pcap,.pcapng"
          hidden
          disabled={isAnalyzing}
          onChange={(e) => handleFile(e.target.files?.[0])}
        />
        <div className="upload-icon">
          {isAnalyzing ? <Activity size={28} /> : <FileUp size={28} />}
        </div>
        {isAnalyzing ? (
          <>
            <h3>Analyzing your capture</h3>
            <ol className="progress-steps">
              {steps.map((s, i) => (
                <li key={s.id} className={i < activeIndex ? "done" : i === activeIndex ? "current" : ""}>
                  {i < activeIndex ? <CheckCircle2 size={16} /> : <span className="step-dot" />}
                  {s.label}
                </li>
              ))}
            </ol>
          </>
        ) : (
          <>
            <h3>Drop a capture here</h3>
            <p>or <span>browse your files</span></p>
            <small>.pcap and .pcapng, up to 100 MB</small>
          </>
        )}
      </div>

      {selectedFile && (
        <div className="selected-file card">
          <div className="file-info">
            <div className="file-icon"><FileSearch size={20} /></div>
            <div>
              <strong>{selectedFile.name}</strong>
              <span>{formatSize(selectedFile.size)}</span>
            </div>
          </div>
          <button className="remove-file" onClick={removeFile} disabled={isAnalyzing} aria-label="Remove file">
            <X size={18} />
          </button>
        </div>
      )}

      <div className="upload-actions">
        <button className="primary-action" disabled={!selectedFile || isAnalyzing} onClick={startAnalysis}>
          {isAnalyzing ? <Activity size={17} /> : <Shield size={17} />}
          {isAnalyzing ? "Analyzing…" : "Analyze capture"}
        </button>
        <span><Info size={14} /> Encrypted payloads are never decrypted.</span>
      </div>

      <div className="analysis-info-grid">
        <InfoCard icon={<Network size={19} />} title="Protocol detection" text="Finds IKE, ESP, AH and NAT traversal automatically." />
        <InfoCard icon={<LockKeyhole size={19} />} title="Algorithm review" text="Checks the negotiated encryption, integrity and key exchange." />
        <InfoCard icon={<Activity size={19} />} title="Traffic inference" text="Estimates the ESP cipher family from packet sizes when it isn't negotiated in view." />
      </div>
    </section>
  );
}

function HistoryPage() {
  return (
    <section className="content">
      <div className="empty-page card">
        <div className="empty-icon"><History size={28} /></div>
        <h3>No saved analyses</h3>
        <p>Past analyses will be listed here once history is available. For now, results last until you reload the page.</p>
      </div>
    </section>
  );
}

/* =========================================================
   COMPONENTS
========================================================= */

function NavItem({ icon, label, active, onClick }) {
  return (
    <button className={`nav-item ${active ? "active" : ""}`} onClick={onClick} aria-current={active ? "page" : undefined}>
      {icon}
      <span>{label}</span>
    </button>
  );
}

function ScoreGauge({ score, label }) {
  const value = Number.isFinite(Number(score)) ? Math.max(0, Math.min(100, Number(score))) : null;
  const radius = 80;
  const arc = Math.PI * radius;
  const offset = value === null ? arc : arc - (value / 100) * arc;
  return (
    <div className={`gauge ${getScoreClass(label)}`} role="img" aria-label={value === null ? "No score" : `Score ${value} out of 100`}>
      <svg viewBox="0 0 200 112">
        <path className="gauge-track" d="M20 100 A80 80 0 0 1 180 100" pathLength={arc} />
        <path className="gauge-fill" d="M20 100 A80 80 0 0 1 180 100" strokeDasharray={arc} strokeDashoffset={offset} />
      </svg>
      <div className="gauge-value">
        <strong>{value ?? "—"}</strong>
        <span>out of 100</span>
      </div>
    </div>
  );
}

function ProtocolItem({ label, value, on }) {
  return (
    <div className={`protocol-item ${on ? "on" : ""}`}>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

function CryptoCard({ icon, title, value, detail, strength }) {
  const s = String(strength || "").toLowerCase();
  const tone = s === "modern" || s === "strong" ? "good" : s === "legacy" ? "warn" : s === "weak" ? "bad" : "";
  return (
    <div className="card crypto-card">
      <div className="crypto-top">
        <div className="crypto-icon">{icon}</div>
        <p className="crypto-title">{title}</p>
        {strength && <span className={`tag tag-${tone}`}>{s}</span>}
      </div>
      <h4>{value}</h4>
      <span>{detail}</span>
    </div>
  );
}

function FilterButton({ active, onClick, children }) {
  return (
    <button className={`filter ${active ? "active" : ""}`} onClick={onClick} aria-pressed={active}>
      {children}
    </button>
  );
}

function Finding({ type, title, description, finding }) {
  let kind = type || "info";
  let heading = title;
  let body = description;
  let recommendation = "";
  let severity = "";

  if (finding) {
    kind = getFindingType(finding.severity);
    heading = finding.title || "Security finding";
    body = finding.explanation || finding.recommendation || "No additional information.";
    recommendation = finding.explanation ? finding.recommendation : "";
    severity = String(finding.severity || "INFO").toLowerCase();
  }

  return (
    <article className={`finding finding-${kind}`}>
      <div className="finding-icon">
        {kind === "danger" || kind === "warning" ? <AlertTriangle size={17} /> : kind === "success" ? <CheckCircle2 size={17} /> : <FileSearch size={17} />}
      </div>
      <div>
        <div className="finding-head">
          <strong>{heading}</strong>
          {severity && <span className={`tag tag-${kind}`}>{severity}</span>}
        </div>
        <p>{body}</p>
        {recommendation && (
          <p className="finding-fix"><b>Fix:</b> {recommendation}</p>
        )}
      </div>
    </article>
  );
}

function MiniStat({ value, label }) {
  return (
    <div className="mini-stat">
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

function InfoCard({ icon, title, text }) {
  return (
    <div className="card info-card">
      <div className="info-card-icon">{icon}</div>
      <div>
        <strong>{title}</strong>
        <p>{text}</p>
      </div>
    </div>
  );
}

function InferenceBadge({ status }) {
  const n = String(status || "").toLowerCase();
  return (
    <div className={`ambiguous-badge ${n === "inferred" ? "inference-success" : n === "ambiguous" ? "inference-warning" : ""}`}>
      {n === "inferred" ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
      {status}
    </div>
  );
}

/* =========================================================
   HELPERS
========================================================= */

function rank(severity) {
  const i = SEVERITY_ORDER.indexOf(String(severity || "INFO").toUpperCase());
  return i === -1 ? SEVERITY_ORDER.length : i;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function getScoreClass(label) {
  const v = String(label || "").toLowerCase();
  if (v.includes("strong") || v.includes("good") || v.includes("secure")) return "score-strong";
  if (v.includes("moderate") || v.includes("medium") || v.includes("acceptable")) return "score-moderate";
  if (v.includes("weak") || v.includes("critical") || v.includes("poor")) return "score-danger";
  return "";
}

function getFindingType(severity) {
  const v = String(severity || "").toUpperCase();
  if (v === "HIGH" || v === "CRITICAL") return "danger";
  if (v === "MEDIUM" || v === "WARNING" || v === "LOW") return "warning";
  return "info";
}

function formatParameterName(parameter) {
  if (!parameter) return "Parameter";
  return String(parameter).replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function getOriginalFilename(filename) {
  if (!filename) return "Unknown capture";
  return filename.replace(/^[0-9a-f]{8}-[0-9a-f-]{27}_/i, "");
}

function getInferenceStatus(result) {
  const inference = result?.analysis?.esp_inference;
  if (!inference) return "Waiting";
  const summary = inference.summary || {};
  if (summary.flows_inferred > 0) return "Inferred";
  if (summary.flows_ambiguous > 0) return "Ambiguous";
  return "Unknown";
}

function getInferenceConfidence(result) {
  const flows = result?.analysis?.esp_inference?.flows;
  if (!flows?.length) return 0;
  const avg = flows.reduce((sum, f) => sum + Number(f.confidence || 0), 0) / flows.length;
  return Math.round(avg <= 1 ? avg * 100 : avg);
}

function getInferenceReason(result) {
  const inference = result?.analysis?.esp_inference;
  if (!inference) return "No traffic inference has been performed.";
  if (inference.summary?.reason_if_none) return inference.summary.reason_if_none;
  const first = inference.flows?.[0];
  if (first?.reasoning?.length) return first.reasoning[0];
  if (first?.reason) return first.reason;
  return "Traffic-based inference completed.";
}

export default App;
