import { useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  ChevronRight,
  FileSearch,
  FileUp,
  History,
  Home,
  LockKeyhole,
  Network,
  Shield,
  Upload,
  X,
  Zap,
} from "lucide-react";

import "./App.css";

const API_BASE_URL = "http://localhost:8000";

function App() {
  const [page, setPage] = useState("overview");
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [error, setError] = useState("");

  const fileInputRef = useRef(null);

  /* =========================================================
     FILE HANDLING
  ========================================================= */

  const handleFile = (file) => {
    if (!file) return;

    const validExtension =
      file.name.toLowerCase().endsWith(".pcap") ||
      file.name.toLowerCase().endsWith(".pcapng");

    if (!validExtension) {
      setError("Please select a .pcap or .pcapng file.");
      setSelectedFile(null);
      return;
    }

    setError("");
    setSelectedFile(file);
  };

  const handleDrop = (event) => {
    event.preventDefault();
    setDragActive(false);

    const file = event.dataTransfer.files?.[0];
    handleFile(file);
  };

  const removeFile = () => {
    if (isAnalyzing) return;

    setSelectedFile(null);
    setError("");

    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  /* =========================================================
     REAL BACKEND ANALYSIS
  ========================================================= */

  const startAnalysis = async () => {
    if (!selectedFile || isAnalyzing) return;

    try {
      setIsAnalyzing(true);
      setError("");

      /* -----------------------------------------------------
         STEP 1 — UPLOAD
      ----------------------------------------------------- */

      const formData = new FormData();
      formData.append("file", selectedFile);

      const uploadResponse = await fetch(
        `${API_BASE_URL}/api/analysis/upload`,
        {
          method: "POST",
          body: formData,
        }
      );

      if (!uploadResponse.ok) {
        const errorData = await uploadResponse.json().catch(() => ({}));

        throw new Error(
          errorData.detail || "Failed to upload PCAP file."
        );
      }

      const uploadData = await uploadResponse.json();

      console.log("PCAP uploaded:", uploadData);

      /* -----------------------------------------------------
         STEP 2 — ANALYZE
      ----------------------------------------------------- */

      const analysisResponse = await fetch(
        `${API_BASE_URL}/api/analysis/analyze/${uploadData.analysis_id}`,
        {
          method: "POST",
        }
      );

      if (!analysisResponse.ok) {
        const errorData = await analysisResponse.json().catch(() => ({}));

        throw new Error(
          errorData.detail || "PCAP analysis failed."
        );
      }

      const analysisData = await analysisResponse.json();

      console.log("Analysis completed:", analysisData);

      setAnalysisResult(analysisData);
      setPage("analysis");
    } catch (err) {
      console.error("Analysis error:", err);

      setError(
        err.message ||
          "Unable to connect to the analysis backend."
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  /* =========================================================
     NAVIGATION
  ========================================================= */

  const openUploadPage = () => {
    if (isAnalyzing) return;

    setPage("upload");
    setError("");
  };

  const openAnalysisPage = () => {
    if (analysisResult) {
      setPage("analysis");
    } else {
      setError(
        "No analysis is available yet. Upload and analyze a PCAP first."
      );
    }
  };

  return (
    <div className="app-shell">

      {/* =====================================================
          SIDEBAR
      ===================================================== */}

      <aside className="sidebar">

        <div className="brand">
          <div className="brand-icon">
            <Shield size={22} />
          </div>

          <div>
            <h1>IPSecGuard</h1>
            <span>Protocol Analyzer</span>
          </div>
        </div>

        <nav className="navigation">

          <NavItem
            icon={<Home size={18} />}
            label="Overview"
            active={page === "overview"}
            onClick={() => setPage("overview")}
          />

          <NavItem
            icon={<Upload size={18} />}
            label="Analyze PCAP"
            active={page === "upload"}
            onClick={openUploadPage}
          />

          <NavItem
            icon={<BarChart3 size={18} />}
            label="Analysis"
            active={page === "analysis"}
            onClick={openAnalysisPage}
          />

          <NavItem
            icon={<History size={18} />}
            label="History"
            active={page === "history"}
            onClick={() => setPage("history")}
          />

        </nav>

        <div className="sidebar-bottom">

          <div className="system-status">

            <span className="status-dot" />

            <div>
              <strong>
                {isAnalyzing
                  ? "Analyzer Busy"
                  : "Analyzer Online"}
              </strong>

              <small>
                {isAnalyzing
                  ? "Analyzing PCAP..."
                  : "Backend connected"}
              </small>
            </div>

          </div>

          <div className="version">
            SIH 26160 • v1.0
          </div>

        </div>

      </aside>

      {/* =====================================================
          MAIN
      ===================================================== */}

      <main className="main-content">

        <header className="topbar">

          <div>

            <p className="eyebrow">
              SECURITY OPERATIONS
            </p>

            <h2>
              {page === "upload"
                ? "Analyze IPsec Traffic"
                : page === "analysis"
                  ? "Security Analysis"
                  : page === "history"
                    ? "Analysis History"
                    : "IPsec Security Analyzer"}
            </h2>

          </div>

          <button
            className="upload-button"
            onClick={openUploadPage}
            disabled={isAnalyzing}
          >
            <Upload size={17} />

            {isAnalyzing
              ? "Analyzing..."
              : "Analyze PCAP"}
          </button>

        </header>

        {/* ===================================================
            GLOBAL ERROR
        =================================================== */}

        {error && (
          <div className="global-error">

            <AlertTriangle size={17} />

            <span>{error}</span>

            <button
              onClick={() => setError("")}
              aria-label="Close error"
            >
              <X size={15} />
            </button>

          </div>
        )}

        {/* ===================================================
            PAGES
        =================================================== */}

        {page === "overview" && (
          <OverviewPage
            analysisResult={analysisResult}
            onAnalyze={openUploadPage}
            onViewAnalysis={openAnalysisPage}
          />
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
            isAnalyzing={isAnalyzing}
          />
        )}

        {page === "analysis" && (
          <AnalysisPage
            analysisResult={analysisResult}
            onAnalyze={openUploadPage}
          />
        )}

        {page === "history" && (
          <HistoryPage />
        )}

      </main>

    </div>
  );
}

/* =========================================================
   OVERVIEW PAGE
========================================================= */

function OverviewPage({
  analysisResult,
  onAnalyze,
  onViewAnalysis,
}) {
  const security =
    analysisResult?.analysis?.security_assessment;

  const packet =
    analysisResult?.analysis?.packet_analysis;

  const ike =
    analysisResult?.analysis?.ike_analysis;

  const esp =
    analysisResult?.analysis?.esp_analysis;

  const score =
    security?.security_score ?? null;

  const scoreLabel =
    security?.score_label || "Not assessed";

  return (
    <section className="content">

      <div className="hero-row">

        <div>

          <p className="section-label">
            CURRENT ANALYSIS
          </p>

          <h3>
            VPN Security Overview
          </h3>

          <p className="muted">
            Analyze captured IPsec traffic and identify
            observable security characteristics.
          </p>

        </div>

        <div className="analysis-id">

          <span>ANALYSIS ID</span>

          <strong>
            {analysisResult?.analysis_id
              ? `${analysisResult.analysis_id.slice(0, 8)}...`
              : "No analysis"}
          </strong>

        </div>

      </div>

      {/* SCORE + PROTOCOL */}

      <div className="top-grid">

        <div className="score-card card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                SECURITY SCORE
              </p>

              <h4>
                Overall Assessment
              </h4>

            </div>

            <Shield size={22} />

          </div>

          <div className="score-content">

            <div className="score-ring">

              <strong>
                {score ?? "—"}
              </strong>

              <span>
                / 100
              </span>

            </div>

            <div>

              <div
                className={`score-status ${getScoreClass(
                  scoreLabel
                )}`}
              >

                {getScoreIcon(scoreLabel)}

                {scoreLabel}

              </div>

              <p>
                {security
                  ? `Risk score: ${
                      security.risk_score ?? "—"
                    }`
                  : "Upload and analyze a PCAP to generate a security assessment."}
              </p>

            </div>

          </div>

        </div>

        {/* PROTOCOL */}

        <div className="card protocol-card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                PROTOCOL
              </p>

              <h4>
                VPN Stack
              </h4>

            </div>

            <Network size={22} />

          </div>

          <div className="protocol-items">

            <ProtocolItem
              label="IKE"
              value={
                ike?.ike_versions?.join(", ") ||
                "Not detected"
              }
            />

            <ProtocolItem
              label="ESP"
              value={
                packet?.protocols?.esp_detected
                  ? "Detected"
                  : "Not detected"
              }
              success={
                packet?.protocols?.esp_detected
              }
            />

            <ProtocolItem
              label="AH"
              value={
                packet?.protocols?.ah_detected
                  ? "Detected"
                  : "Not detected"
              }
            />

            <ProtocolItem
              label="NAT-T"
              value={
                ike?.nat_t_detected
                  ? "Detected"
                  : "Not detected"
              }
            />

          </div>

        </div>

      </div>

      {/* CRYPTOGRAPHIC ANALYSIS */}

      <div className="section-header">

        <div>

          <p className="section-label">
            CRYPTOGRAPHIC ANALYSIS
          </p>

          <h3>
            Negotiated Security
          </h3>

        </div>

      </div>

      <div className="crypto-grid">

        <CryptoCard
          icon={<LockKeyhole />}
          title="Encryption"
          value={
            security?.encryption?.name ||
            "Not determined"
          }
          detail={
            security?.encryption?.key_length
              ? `${security.encryption.key_length}-bit authenticated encryption`
              : "Configuration not available"
          }
          active={Boolean(security?.encryption)}
        />

        <CryptoCard
          icon={<Zap />}
          title="PRF"
          value={
            security?.prf?.name ||
            "Not determined"
          }
          detail={
            security?.prf?.security_notes ||
            security?.prf?.strength ||
            "PRF information unavailable"
          }
          active={Boolean(security?.prf)}
        />

        <CryptoCard
          icon={<Network />}
          title="Key Exchange"
          value={
            security?.dh_group?.name ||
            "Not determined"
          }
          detail={
            security?.dh_group?.security_notes ||
            "DH information unavailable"
          }
          active={Boolean(security?.dh_group)}
        />

      </div>

      {/* FINDINGS */}

      <div className="section-header findings-header">

        <div>

          <p className="section-label">
            SECURITY FINDINGS
          </p>

          <h3>
            Evidence & Observations
          </h3>

        </div>

        {analysisResult && (
          <button
            className="text-button"
            onClick={onViewAnalysis}
          >
            View all
            <ChevronRight size={15} />
          </button>
        )}

      </div>

      <div className="findings-grid">

        {security?.findings?.length ? (

          security.findings
            .slice(0, 4)
            .map((finding, index) => (
              <Finding
                key={`${finding.category || "finding"}-${index}`}
                finding={finding}
              />
            ))

        ) : (

          <>
            <Finding
              type="info"
              title="No analysis yet"
              description="Upload a PCAP capture to generate security findings."
            />

            <Finding
              type="info"
              title="Observable security assessment"
              description="IPsec configuration will be evaluated from the captured traffic."
            />
          </>

        )}

      </div>

      {/* ESP + INFERENCE */}

      <div className="bottom-grid">

        <div className="card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                ESP TRAFFIC
              </p>

              <h4>
                Flow Statistics
              </h4>

            </div>

            <Activity size={21} />

          </div>

          <div className="stats-grid">

            <MiniStat
              value={
                analysisResult
                  ? esp?.packet_count ?? 0
                  : "—"
              }
              label="ESP Packets"
            />

            <MiniStat
              value={
                analysisResult
                  ? esp?.unique_spis?.length ?? 0
                  : "—"
              }
              label="SPIs"
            />

            <MiniStat
              value={
                analysisResult
                  ? `${esp?.packet_size_statistics?.average ?? 0} B`
                  : "—"
              }
              label="Avg. Size"
            />

            <MiniStat
              value={
                analysisResult
                  ? packet?.packet_counts?.ike ?? 0
                  : "—"
              }
              label="IKE Packets"
            />

          </div>

        </div>

        <div className="card inference-card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                AI / TRAFFIC INFERENCE
              </p>

              <h4>
                ESP Cipher Family
              </h4>

            </div>

            <FileSearch size={21} />

          </div>

          <div className="inference-result">

            {analysisResult ? (
              <>

                <InferenceBadge
                  status={getInferenceStatus(
                    analysisResult
                  )}
                />

                <strong>
                  {getInferenceConfidence(
                    analysisResult
                  )}
                  % confidence
                </strong>

                <p>
                  {getInferenceReason(
                    analysisResult
                  )}
                </p>

              </>
            ) : (
              <>

                <div className="ambiguous-badge">

                  <AlertTriangle size={16} />

                  Waiting

                </div>

                <strong>
                  No inference yet
                </strong>

                <p>
                  Upload a PCAP capture to perform
                  traffic-based inference.
                </p>

              </>
            )}

          </div>

        </div>

      </div>

      {!analysisResult && (

        <div className="overview-action">

          <button
            className="primary-action"
            onClick={onAnalyze}
          >
            <Upload size={17} />
            Analyze a PCAP
          </button>

        </div>

      )}

    </section>
  );
}

/* =========================================================
   UPLOAD PAGE
========================================================= */

function UploadPage({
  selectedFile,
  dragActive,
  setDragActive,
  handleDrop,
  handleFile,
  removeFile,
  fileInputRef,
  startAnalysis,
  isAnalyzing,
}) {
  return (
    <section className="content upload-page">

      <div className="page-intro">

        <p className="section-label">
          PCAP ANALYSIS
        </p>

        <h3>
          Upload Network Capture
        </h3>

        <p className="muted">
          Upload an IPsec packet capture to analyze
          IKE negotiation, ESP traffic, cryptographic
          configuration and observable security
          characteristics.
        </p>

      </div>

      <div
        className={`upload-zone ${
          dragActive ? "drag-active" : ""
        } ${isAnalyzing ? "upload-disabled" : ""}`}
        onDragOver={(event) => {
          event.preventDefault();

          if (!isAnalyzing) {
            setDragActive(true);
          }
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(event) => {
          if (!isAnalyzing) {
            handleDrop(event);
          }
        }}
        onClick={() => {
          if (!isAnalyzing) {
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
          onChange={(event) =>
            handleFile(event.target.files?.[0])
          }
        />

        <div className="upload-icon">

          {isAnalyzing ? (
            <Activity size={30} />
          ) : (
            <FileUp size={30} />
          )}

        </div>

        <h3>
          {isAnalyzing
            ? "Analyzing capture..."
            : "Drop your PCAP file here"}
        </h3>

        <p>

          {isAnalyzing ? (
            "Please wait while the backend analyzes your traffic."
          ) : (
            <>
              or <span>browse from your computer</span>
            </>
          )}

        </p>

        {!isAnalyzing && (
          <small>
            Supported formats: .pcap, .pcapng
          </small>
        )}

      </div>

      {selectedFile && (

        <div className="selected-file card">

          <div className="file-info">

            <div className="file-icon">

              <FileSearch size={21} />

            </div>

            <div>

              <strong>
                {selectedFile.name}
              </strong>

              <span>
                {(selectedFile.size / 1024).toFixed(1)} KB
              </span>

            </div>

          </div>

          <button
            className="remove-file"
            onClick={removeFile}
            disabled={isAnalyzing}
          >
            <X size={18} />
          </button>

        </div>

      )}

      <div className="analysis-info-grid">

        <InfoCard
          icon={<Network size={20} />}
          title="Protocol Detection"
          text="Detect IKE, ESP and AH traffic automatically."
        />

        <InfoCard
          icon={<LockKeyhole size={20} />}
          title="Cryptographic Analysis"
          text="Inspect observable encryption and key-exchange parameters."
        />

        <InfoCard
          icon={<Activity size={20} />}
          title="Traffic Inference"
          text="Extract ESP traffic features for ML-based analysis."
        />

      </div>

      <div className="upload-actions">

        <button
          className="primary-action"
          disabled={!selectedFile || isAnalyzing}
          onClick={startAnalysis}
        >

          {isAnalyzing ? (
            <Activity size={17} />
          ) : (
            <Shield size={17} />
          )}

          {isAnalyzing
            ? "Analyzing PCAP..."
            : "Analyze Capture"}

        </button>

        <span>
          Analysis does not decrypt protected user payloads.
        </span>

      </div>

    </section>
  );
}

/* =========================================================
   ANALYSIS PAGE
========================================================= */

function AnalysisPage({
  analysisResult,
  onAnalyze,
}) {
  if (!analysisResult) {
    return (
      <section className="content">

        <div className="empty-page card">

          <BarChart3 size={35} />

          <h3>
            Analysis Results
          </h3>

          <p>
            Upload and analyze a PCAP capture to view
            detailed security results here.
          </p>

          <button
            className="primary-action"
            onClick={onAnalyze}
          >
            <Upload size={17} />
            Analyze PCAP
          </button>

        </div>

      </section>
    );
  }

  const analysis = analysisResult.analysis || {};

  const packet = analysis.packet_analysis || {};
  const ike = analysis.ike_analysis || {};
  const esp = analysis.esp_analysis || {};
  const inference = analysis.esp_inference || {};
  const security = analysis.security_assessment || {};

  const displayFilename = getOriginalFilename(
    analysisResult.filename
  );

  return (
    <section className="content">

      {/* ===================================================
          HEADER
      =================================================== */}

      <div className="hero-row">

        <div>

          <p className="section-label">
            ANALYSIS COMPLETED
          </p>

          <h3>
            {displayFilename}
          </h3>

          <p className="muted">
            Complete observable IPsec traffic assessment.
          </p>

        </div>

        <div className="analysis-id">

          <span>ANALYSIS ID</span>

          <strong>
            {analysisResult.analysis_id?.slice(0, 12)}...
          </strong>

        </div>

      </div>

      {/* ===================================================
          SCORE + PROTOCOL
      =================================================== */}

      <div className="top-grid">

        <div className="score-card card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                SECURITY SCORE
              </p>

              <h4>
                Overall Assessment
              </h4>

            </div>

            <Shield size={22} />

          </div>

          <div className="score-content">

            <div className="score-ring">

              <strong>
                {security.security_score ?? "—"}
              </strong>

              <span>
                / 100
              </span>

            </div>

            <div>

              <div
                className={`score-status ${getScoreClass(
                  security.score_label
                )}`}
              >

                {getScoreIcon(
                  security.score_label
                )}

                {security.score_label ||
                  "Not assessed"}

              </div>

              <p>
                Risk score:{" "}
                {security.risk_score ?? "—"}
              </p>

            </div>

          </div>

        </div>

        {/* =================================================
            DETECTED PROTOCOLS
        ================================================= */}

        <div className="card protocol-card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                DETECTED PROTOCOLS
              </p>

              <h4>
                VPN Stack
              </h4>

            </div>

            <Network size={22} />

          </div>

          <div className="protocol-items">

            <ProtocolItem
              label="IKE"
              value={
                ike.ike_versions?.join(", ") ||
                "Not detected"
              }
            />

            <ProtocolItem
              label="ESP"
              value={
                packet.protocols?.esp_detected
                  ? `${esp.packet_count ?? 0} packets`
                  : "Not detected"
              }
              success={
                packet.protocols?.esp_detected
              }
            />

            <ProtocolItem
              label="AH"
              value={
                packet.protocols?.ah_detected
                  ? "Detected"
                  : "Not detected"
              }
            />

            <ProtocolItem
              label="NAT-T"
              value={
                ike.nat_t_detected
                  ? "Detected"
                  : "Not detected"
              }
            />

          </div>

        </div>

      </div>

      {/* ===================================================
          CRYPTOGRAPHIC ANALYSIS
      =================================================== */}

      <div className="section-header">

        <div>

          <p className="section-label">
            CRYPTOGRAPHIC ANALYSIS
          </p>

          <h3>
            Negotiated Security
          </h3>

        </div>

      </div>

      <div className="crypto-grid">

        <CryptoCard
          icon={<LockKeyhole />}
          title="Encryption"
          value={
            security.encryption?.name ||
            "Unknown"
          }
          detail={
            security.encryption?.key_length
              ? `${security.encryption.key_length}-bit authenticated encryption`
              : "Key length unavailable"
          }
          active={Boolean(
            security.encryption
          )}
        />

        <CryptoCard
          icon={<Zap />}
          title="PRF"
          value={
            security.prf?.name ||
            "Unknown"
          }
          detail={
            security.prf?.security_notes ||
            security.prf?.strength ||
            "Not determined"
          }
          active={Boolean(
            security.prf
          )}
        />

        <CryptoCard
          icon={<Network />}
          title="Key Exchange"
          value={
            security.dh_group?.name ||
            "Unknown"
          }
          detail={
            security.dh_group?.security_notes ||
            "Not determined"
          }
          active={Boolean(
            security.dh_group
          )}
        />

      </div>

      {/* ===================================================
          FINDINGS
      =================================================== */}

      <div className="section-header">

        <div>

          <p className="section-label">
            SECURITY FINDINGS
          </p>

          <h3>
            Evidence & Observations
          </h3>

        </div>

      </div>

      <div className="findings-grid">

        {security.findings?.length ? (

          security.findings.map(
            (finding, index) => (
              <Finding
                key={`${finding.category || "finding"}-${index}`}
                finding={finding}
              />
            )
          )

        ) : (

          <Finding
            type="info"
            title="No findings available"
            description="The backend did not return any security findings."
          />

        )}

      </div>

      {/* ===================================================
          ESP TRAFFIC + INFERENCE
      =================================================== */}

      <div className="bottom-grid">

        <div className="card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                ESP TRAFFIC
              </p>

              <h4>
                Flow Statistics
              </h4>

            </div>

            <Activity size={21} />

          </div>

          <div className="stats-grid">

            <MiniStat
              value={
                analysis.esp_features?.flows_total ??
                esp.unique_spis?.length ??
                0
              }
              label="Flows"
            />

            <MiniStat
              value={
                esp.packet_count ?? 0
              }
              label="Packets"
            />

            <MiniStat
              value={`${esp.packet_size_statistics?.average ?? 0} B`}
              label="Avg. Size"
            />

            <MiniStat
              value={
                esp.unique_spis?.length ?? 0
              }
              label="SPIs"
            />

          </div>

        </div>

        {/* INFERENCE */}

        <div className="card inference-card">

          <div className="card-heading">

            <div>

              <p className="section-label">
                AI / TRAFFIC INFERENCE
              </p>

              <h4>
                ESP Cipher Family
              </h4>

            </div>

            <FileSearch size={21} />

          </div>

          <div className="inference-result">

            <InferenceBadge
              status={getInferenceStatus(
                analysisResult
              )}
            />

            <strong>
              {getInferenceConfidence(
                analysisResult
              )}
              % confidence
            </strong>

            <p>
              {getInferenceReason(
                analysisResult
              )}
            </p>

          </div>

        </div>

      </div>

      {/* ===================================================
          OBSERVABILITY
      =================================================== */}

      {security.undetermined_parameters?.length > 0 && (

        <>

          <div className="section-header">

            <div>

              <p className="section-label">
                OBSERVABILITY
              </p>

              <h3>
                Parameters Not Fully Determined
              </h3>

            </div>

          </div>

          <div className="findings-grid">

            {security.undetermined_parameters.map(
              (item, index) => (
                <Finding
                  key={`${item.parameter || "parameter"}-${index}`}
                  type="warning"
                  title={formatParameterName(
                    item.parameter
                  )}
                  description={
                    item.reason ||
                    `Status: ${
                      item.status || "not determined"
                    }`
                  }
                />
              )
            )}

          </div>

        </>

      )}

      {/* ===================================================
          FINDING SUMMARY
      =================================================== */}

      {security.finding_summary && (
        <FindingSummary
          summary={security.finding_summary}
        />
      )}

    </section>
  );
}

/* =========================================================
   HISTORY
========================================================= */

function HistoryPage() {
  return (
    <section className="content">

      <div className="empty-page card">

        <History size={35} />

        <h3>
          Analysis History
        </h3>

        <p>
          Previous PCAP analyses will appear here.
        </p>

        <small>
          Persistent history will be added later.
        </small>

      </div>

    </section>
  );
}

/* =========================================================
   COMPONENTS
========================================================= */

function NavItem({
  icon,
  label,
  active,
  onClick,
}) {
  return (
    <button
      className={`nav-item ${
        active ? "active" : ""
      }`}
      onClick={onClick}
    >
      {icon}
      <span>{label}</span>
    </button>
  );
}

function ProtocolItem({
  label,
  value,
  success,
}) {
  return (
    <div className="protocol-item">

      <span>
        {label}
      </span>

      <strong
        className={
          success ? "success-text" : ""
        }
      >
        {value}
      </strong>

    </div>
  );
}

function CryptoCard({
  icon,
  title,
  value,
  detail,
  active = true,
}) {
  return (
    <div className="card crypto-card">

      <div className="crypto-icon">
        {icon}
      </div>

      <div>

        <p className="crypto-title">
          {title}
        </p>

        <h4>
          {value}
        </h4>

        <span>
          {detail}
        </span>

      </div>

      {active && (
        <CheckCircle2
          className="check-icon"
          size={18}
        />
      )}

    </div>
  );
}

/* =========================================================
   FINDING COMPONENT
========================================================= */

function Finding({
  type,
  title,
  description,
  finding,
}) {
  let actualType = type || "info";
  let actualTitle = title;
  let actualDescription = description;

  if (finding) {
    actualType = getFindingType(
      finding.severity
    );

    actualTitle =
      finding.title ||
      "Security finding";

    actualDescription =
      finding.explanation ||
      finding.recommendation ||
      "No additional information.";
  }

  const findingClass =
    actualType === "success"
      ? "finding-success"
      : actualType === "warning"
        ? "finding-warning"
        : actualType === "danger"
          ? "finding-danger"
          : "finding-info";

  return (
    <div
      className={`finding ${findingClass}`}
    >

      <div className="finding-icon">

        {actualType === "success" ? (
          <CheckCircle2 size={18} />
        ) : actualType === "danger" ? (
          <AlertTriangle size={18} />
        ) : actualType === "warning" ? (
          <AlertTriangle size={18} />
        ) : (
          <FileSearch size={18} />
        )}

      </div>

      <div>

        <strong>
          {actualTitle}
        </strong>

        <p>
          {actualDescription}
        </p>

      </div>

    </div>
  );
}

/* =========================================================
   FINDING SUMMARY
========================================================= */

function FindingSummary({
  summary,
}) {
  const entries = Object.entries(summary);

  if (!entries.length) {
    return null;
  }

  return (
    <div className="finding-summary card">

      <div className="card-heading">

        <div>

          <p className="section-label">
            FINDING SUMMARY
          </p>

          <h4>
            Assessment Breakdown
          </h4>

        </div>

        <BarChart3 size={21} />

      </div>

      <div className="summary-items">

        {entries.map(
          ([severity, count]) => (
            <div
              className="summary-item"
              key={severity}
            >

              <span>
                {severity}
              </span>

              <strong>
                {count}
              </strong>

            </div>
          )
        )}

      </div>

    </div>
  );
}

function MiniStat({
  value,
  label,
}) {
  return (
    <div className="mini-stat">

      <strong>
        {value}
      </strong>

      <span>
        {label}
      </span>

    </div>
  );
}

function InfoCard({
  icon,
  title,
  text,
}) {
  return (
    <div className="card info-card">

      <div className="info-card-icon">
        {icon}
      </div>

      <div>

        <strong>
          {title}
        </strong>

        <p>
          {text}
        </p>

      </div>

    </div>
  );
}

function InferenceBadge({
  status,
}) {
  const normalized =
    String(status || "")
      .toLowerCase();

  const isInferred =
    normalized === "inferred";

  const isAmbiguous =
    normalized === "ambiguous";

  return (
    <div
      className={`ambiguous-badge ${
        isInferred
          ? "inference-success"
          : isAmbiguous
            ? "inference-warning"
            : ""
      }`}
    >

      {isInferred ? (
        <CheckCircle2 size={16} />
      ) : (
        <AlertTriangle size={16} />
      )}

      {status}

    </div>
  );
}

/* =========================================================
   SCORE HELPERS
========================================================= */

function getScoreClass(label) {
  const value =
    String(label || "")
      .toLowerCase();

  if (
    value.includes("strong") ||
    value.includes("good") ||
    value.includes("secure")
  ) {
    return "score-strong";
  }

  if (
    value.includes("moderate") ||
    value.includes("medium")
  ) {
    return "score-moderate";
  }

  if (
    value.includes("weak") ||
    value.includes("critical") ||
    value.includes("poor")
  ) {
    return "score-danger";
  }

  return "";
}

function getScoreIcon(label) {
  const value =
    String(label || "")
      .toLowerCase();

  if (
    value.includes("strong") ||
    value.includes("good") ||
    value.includes("secure")
  ) {
    return <CheckCircle2 size={18} />;
  }

  if (
    value.includes("weak") ||
    value.includes("critical") ||
    value.includes("poor")
  ) {
    return <AlertTriangle size={18} />;
  }

  return <Activity size={18} />;
}

/* =========================================================
   FINDING HELPERS
========================================================= */

function getFindingType(severity) {
  const value =
    String(severity || "")
      .toUpperCase();

  /*
   * INFO means the analyzer is reporting an observation.
   * It should not automatically be treated as a weakness.
   */

  if (value === "INFO") {
    return "info";
  }

  if (
    value === "HIGH" ||
    value === "CRITICAL"
  ) {
    return "danger";
  }

  if (
    value === "MEDIUM" ||
    value === "WARNING" ||
    value === "LOW"
  ) {
    return "warning";
  }

  /*
   * Unknown severities remain informational rather
   * than being incorrectly presented as secure.
   */

  return "info";
}

function formatParameterName(parameter) {
  if (!parameter) {
    return "Parameter";
  }

  return String(parameter)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (char) =>
      char.toUpperCase()
    );
}

/* =========================================================
   FILENAME HELPER
========================================================= */

function getOriginalFilename(filename) {
  if (!filename) {
    return "Unknown capture";
  }

  /*
   * Backend currently returns:
   *
   * UUID_original_filename.pcapng
   *
   * Remove the UUID prefix for the UI.
   */

  return filename.replace(
    /^[0-9a-f]{8}-[0-9a-f-]{27}_/i,
    ""
  );
}

/* =========================================================
   INFERENCE HELPERS
========================================================= */

function getInferenceStatus(result) {
  const inference =
    result?.analysis?.esp_inference;

  if (!inference) {
    return "Waiting";
  }

  const summary =
    inference.summary || {};

  if (
    summary.flows_inferred > 0
  ) {
    return "Inferred";
  }

  if (
    summary.flows_ambiguous > 0
  ) {
    return "Ambiguous";
  }

  return "Unknown";
}

function getInferenceConfidence(result) {
  const flows =
    result?.analysis?.esp_inference?.flows;

  if (!flows?.length) {
    return 0;
  }

  const confidence =
    flows.reduce(
      (sum, flow) =>
        sum + Number(flow.confidence || 0),
      0
    ) / flows.length;

  /*
   * Backend confidence may already be represented
   * as a percentage or decimal.
   */

  if (confidence <= 1) {
    return Math.round(
      confidence * 100
    );
  }

  return Math.round(confidence);
}

function getInferenceReason(result) {
  const inference =
    result?.analysis?.esp_inference;

  if (!inference) {
    return "No traffic inference has been performed.";
  }

  if (
    inference.summary?.reason_if_none
  ) {
    return inference.summary.reason_if_none;
  }

  const firstFlow =
    inference.flows?.[0];

  if (
    firstFlow?.reasoning?.length
  ) {
    return firstFlow.reasoning[0];
  }

  if (
    firstFlow?.reason
  ) {
    return firstFlow.reason;
  }

  return "Traffic-based inference completed.";
}

export default App;