from fastapi import APIRouter, UploadFile, File, HTTPException
from pathlib import Path
from app.analyzer.ike_analyzer import analyze_ike
import shutil
import uuid
from app.security.scorer import assess_ike_security
from app.security.findings import generate_findings
from app.analyzer.pcap_reader import analyze_pcap
from app.analyzer.esp_analyzer import analyze_esp

router = APIRouter(
    prefix="/api/analysis",
    tags=["Analysis"]
)

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)


@router.post("/upload")
async def upload_pcap(file: UploadFile = File(...)):

    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="No file provided"
        )

    if not file.filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(
            status_code=400,
            detail="Only .pcap and .pcapng files are supported"
        )

    analysis_id = str(uuid.uuid4())

    safe_filename = Path(file.filename).name
    saved_filename = f"{analysis_id}_{safe_filename}"

    file_path = UPLOAD_DIR / saved_filename

    with file_path.open("wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    return {
        "analysis_id": analysis_id,
        "filename": safe_filename,
        "status": "uploaded",
        "message": "PCAP uploaded successfully"
    }


@router.post("/analyze/{analysis_id}")
async def analyze_uploaded_pcap(analysis_id: str):

    matching_files = list(
        UPLOAD_DIR.glob(f"{analysis_id}_*")
    )

    if not matching_files:
        raise HTTPException(
            status_code=404,
            detail="PCAP file not found for this analysis ID"
        )

    file_path = matching_files[0]

    try:
        result = analyze_pcap(str(file_path))
        ike_result = analyze_ike(str(file_path))
        esp_result = analyze_esp(str(file_path))
        security_result = assess_ike_security(
    ike_result,
    esp_result
)
        security_findings = generate_findings(security_result)
        security_result["findings"] = security_findings

        return {
    "analysis_id": analysis_id,
    "status": "analysis_completed",
    "filename": file_path.name,
    "analysis": {
        "packet_analysis": result,
        "ike_analysis": ike_result,
        "esp_analysis": esp_result,
        "security_assessment": security_result
    }
}

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"PCAP analysis failed: {str(e)}"
        )