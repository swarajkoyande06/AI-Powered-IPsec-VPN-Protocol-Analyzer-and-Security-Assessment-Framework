import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.analysis import router as analysis_router

logging.basicConfig(level=logging.INFO)

app = FastAPI(
    title="SIH26160 IPsec VPN Analyzer",
    description=(
        "AI-Powered IPsec VPN Protocol Analyzer and "
        "Security Assessment Framework"
    ),
    version="0.1.0"
)

# Allow the dashboard (React on :3000 / Vite on :5173 / Streamlit on :8501)
# to call the API from the browser. Tighten this list for production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8501",
        "http://127.0.0.1:8501",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analysis_router)


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "SIH26160 IPsec VPN Analyzer"
    }
