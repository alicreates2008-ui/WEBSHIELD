
from typing import Literal

from fastapi import FastAPI, APIRouter, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from scanner.http_headers import build_user_report, scan_http_headers
from scanner.ssl_checker import InvalidDomain, check_ssl
from scanner.security_score import calculate_security_score
from starlette.concurrency import run_in_threadpool

app = FastAPI(
    title="WebShield API",
    description="Website Security Assessment Platform",
    version="1.0.0"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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


class HeaderResult(BaseModel):
    name: str = Field(description="Plain-English name of the header")
    header: str = Field(description="The actual HTTP header name")
    result: Literal["Present", "Missing", "Error"]
    current_value: str | None = Field(default=None, description="The value sent by the website, when present")
    what_this_means: str
    recommended_fix: str | None = None


class HeaderScanResponse(BaseModel):
    domain: str
    scanned_url: str
    final_url: str | None = None
    checked_at: str
    response_code: int | None = None
    scan_completed: bool
    assessment: Literal["Good", "Needs Improvement", "Poor"] | None = None
    summary: str
    message: str | None = Field(default=None, description="Why the scan could not be completed")
    headers: list[HeaderResult]


@router.get(
    "/ssl",
    summary="Check an SSL certificate",
    description="Check the certificate of a public website and report whether the secure connection is valid.",
)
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


@router.get(
    "/headers",
    summary="Scan HTTP security headers",
    description=(
        "Request a public website once and explain, in plain English, which common "
        "security headers are present or missing. A missing header is a missing "
        "precaution, not proof that the site has been compromised."
    ),
    response_model=HeaderScanResponse,
)
async def scan_headers(
    domain: str = Query(
        ...,
        min_length=3,
        max_length=255,
        description="e.g. example.com",
    )
):
    try:
        raw = await scan_http_headers(domain)
        return build_user_report(raw)
    except InvalidDomain as e:
        raise HTTPException(status_code=400, detail=str(e))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="The scan could not be completed. Please try again later.",
        )


@router.get(
    "/security-score",
    summary="Calculate website security score",
    description=(
        "Run SSL and HTTP security-header checks and calculate "
        "a weighted website security score out of 100."
    ),
)
async def scan_security_score(
    domain: str = Query(
        ...,
        min_length=3,
        max_length=255,
        description="e.g. example.com",
    )
):
    try:
        # Run the blocking SSL scan in a worker thread.
        ssl_result = await run_in_threadpool(check_ssl, domain)

        # Run the asynchronous HTTP security-header scan.
        headers_raw = await scan_http_headers(domain)

        # Calculate the combined security score.
        score_report = calculate_security_score(
            ssl_result,
            headers_raw,
        )

        return {
            "domain": ssl_result.get("domain") or headers_raw.get("domain"),
            "security_score": score_report,
            "ssl": ssl_result,
            "http_headers": build_user_report(headers_raw),
        }

    except InvalidDomain as e:
        raise HTTPException(status_code=400, detail=str(e))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="The security assessment could not be completed. Please try again later.",
        )

app.include_router(router)

