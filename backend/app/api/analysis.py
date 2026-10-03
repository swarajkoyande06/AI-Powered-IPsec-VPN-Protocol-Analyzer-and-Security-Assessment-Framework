import logging
import uuid
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile

from app.analyzer.esp_analyzer import analyze_esp
from app.analyzer.esp_inference import infer_esp
from app.analyzer.feature_extractor import extract_esp_features
from app.analyzer.ike_analyzer import analyze_ike
from app.analyzer.pcap_reader import analyze_pcap
from app.security.findings import generate_findings, summarize_findings
from app.security.scorer import assess_ike_security

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/analysis",
    tags=["Analysis"]
)

# Anchored to the backend folder (not the current working directory) so
# uploads always land in backend/uploads, matching .gitignore.
UPLOAD_DIR = Path(__file__).resolve().parents[2] / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB
CHUNK_SIZE = 1024 * 1024

# Classic pcap (both byte orders, micro/nano) and pcapng magic numbers
PCAP_MAGIC_NUMBERS = {
    bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b23c4d"),
    bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("0a0d0d0a"),
}


# NOTE: these are plain `def` (not `async def`) on purpose. Packet parsing
# and file copying are blocking, CPU-bound work; FastAPI runs sync
# endpoints in a thread pool so they do not freeze the event loop.

@router.post("/upload")
def upload_pcap(file: UploadFile = File(...)):

    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")

    if not file.filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(
            status_code=400,
            detail="Only .pcap and .pcapng files are supported"
        )

    analysis_id = str(uuid.uuid4())
    safe_filename = Path(file.filename).name
    file_path = UPLOAD_DIR / f"{analysis_id}_{safe_filename}"

    written = 0

    try:
        with file_path.open("wb") as buffer:
            while True:
                chunk = file.file.read(CHUNK_SIZE)
                if not chunk:
                    break

                if written == 0 and chunk[:4] not in PCAP_MAGIC_NUMBERS:
                    raise HTTPException(
                        status_code=400,
                        detail="File is not a valid pcap/pcapng capture"
                    )

                written += len(chunk)

                if written > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="File too large (limit is "
                               f"{MAX_UPLOAD_BYTES // (1024 * 1024)} MB)"
                    )

                buffer.write(chunk)

        if written == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")

    except HTTPException:
        file_path.unlink(missing_ok=True)
        raise
    except Exception:
        file_path.unlink(missing_ok=True)
        logger.exception("Upload failed")
        raise HTTPException(status_code=500, detail="Failed to save upload")

    return {
        "analysis_id": analysis_id,
        "filename": safe_filename,
        "status": "uploaded",
        "message": "PCAP uploaded successfully"
    }


@router.post("/analyze/{analysis_id}")
def analyze_uploaded_pcap(analysis_id: str):

    # analysis_id goes into a glob pattern; only accept real UUIDs so
    # characters like "*" or ".." cannot select arbitrary files.
    try:
        analysis_id = str(uuid.UUID(analysis_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid analysis ID")

    matching_files = list(UPLOAD_DIR.glob(f"{analysis_id}_*"))

    if not matching_files:
        raise HTTPException(
            status_code=404,
            detail="PCAP file not found for this analysis ID"
        )

    file_path = matching_files[0]

    try:
        packet_analysis = analyze_pcap(str(file_path))
        ike_result = analyze_ike(str(file_path))
        esp_result = analyze_esp(str(file_path))

        esp_features = extract_esp_features(str(file_path))
        esp_inference = infer_esp(esp_features)

        security_result = assess_ike_security(
            ike_result,
            esp_result,
            esp_inference=esp_inference,
            esp_features=esp_features,
        )
        security_result["findings"] = generate_findings(security_result)
        security_result["finding_summary"] = summarize_findings(
            security_result["findings"]
        )

    except Exception as e:
        logger.exception("PCAP analysis failed")
        raise HTTPException(
            status_code=500,
            detail=f"PCAP analysis failed: {e}"
        )

    return {
        "analysis_id": analysis_id,
        "status": "analysis_completed",
        "filename": file_path.name,
        "analysis": {
            "packet_analysis": packet_analysis,
            "ike_analysis": ike_result,
            "esp_analysis": esp_result,
            "esp_features": esp_features,
            "esp_inference": esp_inference,
            "security_assessment": security_result,
        },
    }
