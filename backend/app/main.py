from fastapi import FastAPI
from app.api.analysis import router as analysis_router

app = FastAPI(
    title="SIH26160 IPsec VPN Analyzer",
    description="AI-Powered IPsec VPN Protocol Analyzer and Security Assessment Framework",
    version="0.1.0"
)

app.include_router(analysis_router)


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "SIH26160 IPsec VPN Analyzer"
    }