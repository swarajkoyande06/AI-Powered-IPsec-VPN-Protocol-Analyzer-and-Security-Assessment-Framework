
# VEILRAY — AI-Powered IPsec VPN Protocol Analyzer

VEILRAY is a web-based IPsec VPN traffic analyzer that inspects `.pcap` and `.pcapng` network captures, extracts observable IKE and ESP information, and produces a rule-based security assessment with findings and recommendations.

The project is designed to help users understand VPN negotiation details and identify potentially weak or outdated cryptographic configurations without decrypting application payloads.

> **Important:** The current implementation combines packet parsing, deterministic security rules, and heuristic ESP cipher-family inference. The security assessment engine is explicitly a deterministic evidence-fusion engine, not a trained machine-learning model. Treat inferred results as clues supported by packet metadata—not as proof of the VPN's complete configuration or security.

## Features

- **PCAP / PCAPNG upload:** Upload packet captures through the web interface or API. The backend validates the file type and capture magic bytes and enforces a 100 MB upload limit.
- **Packet and protocol analysis:** Summarizes packet counts and detects IKE, ESP, AH, UDP, and TCP traffic.
- **IKE analysis:** Extracts observable IKE negotiation information, including proposals and cryptographic transforms where available in the capture.
- **ESP analysis:** Examines ESP traffic, Security Parameter Indexes (SPIs), sequence numbers, and packet-level characteristics.
- **ESP feature extraction:** Computes flow-level statistics such as packet lengths, length remainders modulo 16, inter-arrival times, and sequence-number behaviour.
- **Heuristic ESP inference:** Uses packet-length patterns to infer whether a flow is more consistent with AEAD or CBC-HMAC encryption. Results can also be ambiguous, anomalous, or insufficient when evidence is limited.
- **Security assessment:** Evaluates recognized IKE transforms and observable ESP behaviour against the project's security rules.
- **Findings and recommendations:** Produces severity-based findings with evidence, explanations, confidence, and recommended actions.
- **Web dashboard:** A React interface for uploading captures and viewing analysis results.

## How it works

1. Select a `.pcap` or `.pcapng` file in the dashboard.
2. The frontend uploads the capture to the backend.
3. The backend parses the capture and performs packet, IKE, and ESP analysis.
4. ESP flow features are extracted and passed to the inference module.
5. The security assessment combines parsed configuration evidence, observable traffic behaviour, and uncertainty about properties that cannot be established from the capture.
6. The API returns a structured JSON result, which the dashboard displays.

### What can and cannot be established

Some IKE negotiation details may be visible in the initial exchange, while later IKE messages and ESP payloads are encrypted. The analyzer therefore distinguishes parsed evidence from inferred or undetermined properties.

For example:
- IKE proposals and transform identifiers may be parsed when present in the capture.
- ESP SPIs and sequence numbers are observable in ESP headers.
- Packet sizes and timing can be measured from the capture.
- The ESP cipher family may be inferred heuristically from packet-length patterns.
- A passive capture cannot, by itself, prove that endpoint replay protection is enabled or reveal every negotiated property.

The inference module documents its heuristic as **uncalibrated** and caps confidence below certainty. Constant-size traffic can make cipher-family inference ambiguous. A security score is an assessment produced by this project's rules and evidence model; it is not a formal certification or guarantee of security.

## Technology stack

### Backend
- Python
- FastAPI
- Uvicorn
- Scapy
- Pydantic
- python-multipart

### Frontend
- React 19
- Vite
- JavaScript (JSX)
- lucide-react

## Project structure

```text
.
├── IPsec_AI_Analyzer_Explained.md
├── backend/
│   ├── app/
│   │   ├── analyzer/
│   │   │   ├── esp_analyzer.py
│   │   │   ├── esp_inference.py
│   │   │   ├── feature_extractor.py
│   │   │   ├── ike_analyzer.py
│   │   │   ├── packet_utils.py
│   │   │   └── pcap_reader.py
│   │   ├── api/
│   │   │   └── analysis.py
│   │   ├── models/
│   │   │   └── schemas.py
│   │   ├── security/
│   │   │   ├── findings.py
│   │   │   ├── rules.py
│   │   │   └── scorer.py
│   │   └── main.py
│   ├── tests/
│   ├── requirements.txt
│   └── requirements-dev.txt
├── frontend/
│   ├── src/
│   │   ├── pages/
│   │   ├── App.jsx
│   │   └── ...
│   ├── package.json
│   └── vite.config.js
└── test_pcaps/
    └── ikev2_s2s_ipsec_vpn_aes_gcm.pcapng
```

## Getting started

### Prerequisites

Install:
- Python 3.10 or newer
- Node.js and npm
- Git (optional)

### 1. Clone the repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd AI-Powered-IPsec-VPN-Protocol-Analyzer-and-Security-Assessment-Framework
```

Replace `<YOUR_REPOSITORY_URL>` with the URL of your repository.

### 2. Start the backend

From the project root:

```bash
cd backend
```

Create and activate a virtual environment.

**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies and start the API:

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

The backend should be available at:

- API base: `http://127.0.0.1:8000`
- Health check: `http://127.0.0.1:8000/api/health`
- Interactive API documentation: `http://127.0.0.1:8000/docs`

### 3. Start the frontend

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Vite will print the local development URL, normally `http://localhost:5173`.

**Backend URL configuration:** The current frontend source defines an API base URL directly in `frontend/src/App.jsx` and points to the project's hosted Render service. If you want the local frontend to use your local backend, change that constant to:

```javascript
const API_BASE_URL = "http://127.0.0.1:8000";
```

For a more flexible deployment, move this value to a Vite environment variable (for example, `import.meta.env.VITE_API_BASE_URL`).

## Using the application

1. Open the frontend in your browser.
2. Navigate to the capture analysis/upload page.
3. Choose a `.pcap` or `.pcapng` file.
4. Start the analysis and wait for the upload and analysis stages to complete.
5. Review the returned packet details, IKE/ESP analysis, security score, and findings in the dashboard.

A sample capture is included in `test_pcaps/` and can be used for a basic demonstration.

Only analyze captures that you own or are authorized to inspect. Network captures may contain sensitive metadata and should be handled accordingly.

## API endpoints

The backend exposes the following endpoints:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Checks whether the API is running. |
| `POST` | `/api/analysis/upload` | Uploads a `.pcap` or `.pcapng` file and returns an `analysis_id`. |
| `POST` | `/api/analysis/analyze/{analysis_id}` | Analyzes a previously uploaded capture. |

### Upload example

```bash
curl -X POST "http://127.0.0.1:8000/api/analysis/upload" \
  -F "file=@test_pcaps/ikev2_s2s_ipsec_vpn_aes_gcm.pcapng"
```

The response includes an `analysis_id`. Use it to request analysis:

```bash
curl -X POST "http://127.0.0.1:8000/api/analysis/analyze/YOUR_ANALYSIS_ID"
```

The analysis response contains packet analysis, IKE analysis, ESP analysis, extracted ESP features, ESP inference, and the security assessment.

## Running tests

From the backend directory, with the virtual environment activated:

```bash
pip install -r requirements-dev.txt
pytest
```

The repository includes backend tests for the analysis functionality and ESP inference. If your development requirements do not install `pytest`, install it separately with `pip install pytest`.

## Security and implementation notes

- Uploaded captures are stored under `backend/uploads/`, which is intended to be excluded from version control.
- The upload endpoint accepts `.pcap` and `.pcapng` files and enforces a 100 MB maximum.
- The current backend CORS configuration allows all origins (`*`) for development convenience. Restrict allowed origins before production deployment.
- The frontend currently contains a configured hosted API URL. Update it for your own deployment or local environment.
- Do not upload confidential packet captures to a public or shared deployment unless you have permission and understand the data-handling implications.
- The tool is intended for analysis and learning. Validate important findings with trusted network-security tools and configuration evidence from the VPN endpoints.

## Limitations

- Encrypted traffic hides payload contents and some negotiation details.
- Passive packet captures cannot establish every endpoint-side setting or prove that a security control is enabled.
- ESP cipher-family inference is based on packet-length heuristics and may be inconclusive, especially with small or uniform-size samples.
- The assessment score depends on the project's implemented rules and evidence model; it should not be treated as an industry-standard rating.
- The current security scorer is deterministic and rule-based; this repository does not establish that a trained ML model is being used for the assessment.

**Project:** AI-Powered IPsec VPN Protocol Analyzer and Security Assessment Framework  
**Dashboard name in the frontend:** VEILRAY
