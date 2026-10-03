import { useRef, useState } from "react";
import {
  Upload,
  FileSearch,
  ShieldCheck,
  Network,
  LockKeyhole,
  KeyRound,
  Activity,
  AlertTriangle,
  X,
} from "lucide-react";

function AnalyzePCAP() {
  const inputRef = useRef(null);
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);

  const selectFile = (selectedFile) => {
    if (!selectedFile) return;

    const valid =
      selectedFile.name.toLowerCase().endsWith(".pcap") ||
      selectedFile.name.toLowerCase().endsWith(".pcapng");

    if (!valid) {
      alert("Please select a .pcap or .pcapng file.");
      return;
    }

    setFile(selectedFile);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragging(false);
    selectFile(e.dataTransfer.files[0]);
  };

  const removeFile = () => {
    setFile(null);

    if (inputRef.current) {
      inputRef.current.value = "";
    }
  };

  const formatSize = (bytes) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  };

  return (
    <div className="page">
      <div className="page-heading">
        <div>
          <p className="section-label">TRAFFIC ANALYSIS</p>
          <h3>Analyze PCAP</h3>
          <p className="page-description">
            Upload an IPsec traffic capture to analyze protocols,
            cryptographic configuration and observable security properties.
          </p>
        </div>
      </div>

      <div className="upload-card card">
        {!file ? (
          <div
            className={`drop-zone ${dragging ? "dragging" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            onClick={() => inputRef.current?.click()}
          >
            <input
              ref={inputRef}
              type="file"
              accept=".pcap,.pcapng"
              hidden
              onChange={(e) => selectFile(e.target.files[0])}
            />

            <div className="upload-icon">
              <Upload size={28} />
            </div>

            <h4>Drop your PCAP file here</h4>

            <p>
              or <span>click to browse</span>
            </p>

            <small>
              Supported formats: .pcap and .pcapng
            </small>
          </div>
        ) : (
          <div className="selected-file">
            <div className="file-icon">
              <FileSearch size={24} />
            </div>

            <div className="file-details">
              <strong>{file.name}</strong>
              <span>{formatSize(file.size)}</span>
            </div>

            <button
              className="remove-file"
              onClick={removeFile}
              title="Remove file"
            >
              <X size={17} />
            </button>
          </div>
        )}

        <button
          className={`analyze-button ${!file ? "disabled" : ""}`}
          disabled={!file}
          onClick={() => {
            if (file) {
              console.log("Ready to analyze:", file.name);
            }
          }}
        >
          <FileSearch size={18} />
          Analyze Capture
        </button>
      </div>

      <div className="section-header analysis-capabilities">
        <div>
          <p className="section-label">ANALYSIS ENGINE</p>
          <h3>What we analyze</h3>
        </div>
      </div>

      <div className="capabilities-grid">
        <Capability
          icon={<Network />}
          title="IKE / IPsec"
          description="Detect IKE versions, exchanges and IPsec protocols."
        />

        <Capability
          icon={<LockKeyhole />}
          title="Cryptography"
          description="Identify observable encryption and integrity algorithms."
        />

        <Capability
          icon={<KeyRound />}
          title="Key Exchange"
          description="Analyze DH groups and observable key-exchange properties."
        />

        <Capability
          icon={<ShieldCheck />}
          title="Security Assessment"
          description="Evaluate observable configuration against security rules."
        />

        <Capability
          icon={<Activity />}
          title="ESP Traffic"
          description="Analyze flows, SPIs, sequence numbers and traffic patterns."
        />

        <Capability
          icon={<AlertTriangle />}
          title="AI Inference"
          description="Infer characteristics that cannot be directly observed."
        />
      </div>

      <div className="notice-card">
        <AlertTriangle size={18} />

        <div>
          <strong>Important</strong>
          <p>
            Some VPN properties cannot be conclusively determined from
            encrypted traffic alone. The analyzer reports these as
            undetermined or inferred rather than presenting them as facts.
          </p>
        </div>
      </div>
    </div>
  );
}

function Capability({ icon, title, description }) {
  return (
    <div className="capability-card card">
      <div className="capability-icon">{icon}</div>

      <div>
        <h4>{title}</h4>
        <p>{description}</p>
      </div>
    </div>
  );
}

export default AnalyzePCAP;