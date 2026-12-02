
from fastapi import FastAPI, APIRouter, HTTPException, Query
from scanner.ssl_checker import check_ssl, InvalidDomain

app = FastAPI(
    title="WebShield API",
    description="Website Security Assessment Platform",
    version="1.0.0"
)

@app.get("/")
def home():
    return {
        "message": "WebShield API is running",
        "status": "online"
    }

@app.get("/health")
def health():
    return {"status": "healthy"}

router = APIRouter(prefix="/scan", tags=["scanner"])

@router.get("/ssl")
def scan_ssl(
    domain: str = Query(
        ...,
        min_length=3,
        max_length=255,
        description="e.g. example.com"
    )
):
    try:
        return check_ssl(domain)
    except InvalidDomain as e:
        raise HTTPException(status_code=400, detail=str(e))

app.include_router(router)
