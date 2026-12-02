"""HTTP security headers scanner.

Design: ALL network access goes through `_fetch()`, which must use your
existing safe_network.py (SSRF protection, redirect validation, timeouts).
This file never opens a socket itself. The analysis code below is pure and
only reports what the real response contains.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .ssl_checker import normalize_domain, InvalidDomain  # reuse existing validation

__all__ = [
    "scan_http_headers",
    "analyze_headers",
    "build_user_report",
    "FetchResult",
    "InvalidDomain",
]


from .safe_network import safe_get  # YOUR existing SSRF-safe async function


@dataclass
class FetchResult:
    status_code: int
    headers: dict      # response headers of the FINAL response
    final_url: str     # URL after validated redirects


async def _fetch(url: str, host: str) -> FetchResult:
    """Fetch through the existing safe_get(). No other network code exists here.

    Only the verified host and its www/non-www twin may be visited, so a
    redirect to any other site is rejected by safe_get itself."""
    allowed = {host}
    result = await safe_get(url, allowed)
    if isinstance(result, (tuple, list)):          # (response, final_url)
        resp, final_url = result[0], result[1]
    else:                                          # response only
        resp, final_url = result, str(getattr(result, "url", url))
    return FetchResult(resp.status_code, dict(resp.headers), str(final_url))


def _friendly_error(e: Exception) -> str:
    """Plain-English reason. Never returns the exception text, a path, or a traceback."""
    name = type(e).__name__
    if name == "UnsafeTarget":
        return (
            "The scan was blocked for safety. The address may be private, not allowed, "
            "or it redirected to a website that was not part of this scan."
        )
    if name == "TooManyRedirects":
        return "The website redirected too many times, so the scan stopped."
    if name == "UnreadableResponse":
        return "The website replied, but the reply could not be read."
    if "Timeout" in name:
        return "The website took too long to respond."
    if name in ("SSLError", "SSLCertVerificationError", "CertificateError"):
        return "We could not verify the website's secure connection."
    if name == "gaierror":
        return "The domain name could not be found."
    return "We could not connect to this website. Please check the domain and try again."


# ---- Header knowledge base (what each header does and why it matters) -----
RISKS = {
    "strict-transport-security": (
        "Medium",
        "Without HSTS, browsers can be tricked into using plain HTTP on the first visit "
        "(SSL-stripping), exposing sessions and cookies on hostile networks.",
        "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "content-security-policy": (
        "Medium",
        "Without a CSP, any injected script (XSS) runs with full page privileges. CSP is a "
        "second line of defence that limits what the browser will load and execute.",
        "Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'"),
    "x-frame-options": (
        "Low",
        "The page can be embedded in another site's frame, enabling clickjacking (tricking "
        "users into clicking hidden buttons). Not needed if CSP frame-ancestors is set.",
        "Send: X-Frame-Options: DENY (or SAMEORIGIN), or use CSP frame-ancestors."),
    "x-content-type-options": (
        "Low",
        "Browsers may 'sniff' content types and execute uploaded files as scripts.",
        "Send: X-Content-Type-Options: nosniff"),
    "referrer-policy": (
        "Low",
        "Full page URLs (which may contain tokens or IDs) can leak to third-party sites via the Referer header.",
        "Send: Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": (
        "Informational",
        "Powerful browser features (camera, microphone, geolocation) are not explicitly restricted "
        "for the page or embedded content. Impact is limited unless third-party content is embedded.",
        "Send e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()"),
}
ORDER = list(RISKS)


def _entry(name, value, status, severity, issue, risk, fix):
    return {"header": name, "present": value is not None, "value": value, "status": status,
            "severity": severity, "issue": issue, "risk": risk, "recommendation": fix}


def _check_present(name: str, value: str):
    """Return (issue, severity) if a PRESENT header is weak, else None."""
    v = value.lower()
    if name == "strict-transport-security":
        try:
            age = int(v.split("max-age=")[1].split(";")[0].strip().strip('"'))
        except (IndexError, ValueError):
            return "HSTS header is malformed (no valid max-age).", "Medium"
        if age < 15552000:
            return f"HSTS max-age is {age}s (under 6 months).", "Low"
    elif name == "content-security-policy":
        if "'unsafe-inline'" in v or "'unsafe-eval'" in v:
            return "CSP allows 'unsafe-inline' or 'unsafe-eval', weakening XSS protection.", "Medium"
        if any(t in ("*", "http:", "https:", "data:") for d in v.split(";")
               if d.strip().startswith(("default-src", "script-src")) for t in d.split()[1:]):
            return "CSP script sources use a broad wildcard/scheme source.", "Medium"
    elif name == "x-frame-options":
        if v.strip() not in ("deny", "sameorigin"):
            return "Value is not DENY or SAMEORIGIN, so browsers ignore it.", "Low"
    elif name == "x-content-type-options":
        if v.strip() != "nosniff":
            return "Value must be exactly 'nosniff'.", "Low"
    elif name == "referrer-policy":
        if v.strip() in ("unsafe-url", "no-referrer-when-downgrade", ""):
            return "Policy still sends full URLs to other sites.", "Low"
    return None


def analyze_headers(headers: dict, final_url: str) -> dict:
    """Pure analysis of one response's headers."""
    h = {k.lower(): v for k, v in headers.items()}
    is_https = urlsplit(final_url).scheme == "https"
    checks, findings = [], []

    if not is_https:
        findings.append({
            "header": None, "severity": "High",
            "issue": "The site's final page is served over plain HTTP, not HTTPS.",
            "risk": "Traffic, logins and cookies can be read or modified by anyone on the network path.",
            "recommendation": "Enable HTTPS and redirect all HTTP traffic to it."})

    for name in ORDER:
        sev, risk, fix = RISKS[name]
        value = h.get(name)
        if name == "strict-transport-security" and not is_https:
            checks.append(_entry(name, value, "not_applicable", "Informational",
                                 "HSTS is only honoured over HTTPS.", risk, fix))
            continue
        if value is None:
            # X-Frame-Options is redundant if CSP frame-ancestors is present.
            if name == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", "").lower():
                checks.append(_entry(name, None, "covered_by_csp", "Informational",
                                     "Not set, but CSP frame-ancestors already provides clickjacking protection.", risk, fix))
                continue
            e = _entry(name, None, "missing", sev, f"{name} header is missing.", risk, fix)
            checks.append(e); findings.append(e)
            continue
        weak = _check_present(name, value)
        if weak:
            e = _entry(name, value, "weak", weak[1], weak[0], risk, fix)
            checks.append(e); findings.append(e)
        else:
            checks.append(_entry(name, value, "ok", "Informational", None, None, None))

    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("High", "Medium", "Low", "Informational")}
    return {"checks": checks, "findings": findings, "summary": counts}


async def scan_http_headers(domain: str) -> dict:
    """Scan https://<domain>. Raises InvalidDomain for bad input; any
    fetch problem is returned inside the result with a plain-English message."""
    host = normalize_domain(domain)
    url = f"https://{host}/"
    result = {"domain": host, "scanned_url": url,
              "scanned_at": datetime.now(timezone.utc).isoformat(),
              "status": "ok", "http_status": None, "final_url": None, "error": None,
              "checks": [], "findings": [], "summary": None,
              "note": "Passive check: only the response headers of one normal request were analysed."}
    try:
        resp = await _fetch(url, host)
    except InvalidDomain:
        raise
    except Exception as e:
        result.update(status="fetch_error", error={"message": _friendly_error(e)})
        return result
    result.update(http_status=resp.status_code, final_url=resp.final_url)
    result.update(analyze_headers(resp.headers, resp.final_url))
    return result


# ---- Plain-English report (uses analyze_headers output; does not re-scan) ----

_TITLES = {
    "strict-transport-security": "Strict Transport Security",
    "content-security-policy": "Content Security Policy",
    "x-frame-options": "Frame Protection",
    "x-content-type-options": "Content Type Protection",
    "referrer-policy": "Referrer Policy",
    "permissions-policy": "Browser Feature Limits",
}
_CANONICAL = {
    "strict-transport-security": "Strict-Transport-Security",
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
_WHEN_PRESENT = {
    "strict-transport-security":
        "This header is present. It asks browsers to keep using a secure (HTTPS) connection for this website.",
    "content-security-policy":
        "This header is present. It tells the browser which scripts and other content are allowed to load.",
    "x-frame-options":
        "This header is present. It asks browsers not to let other websites embed this page in a hidden frame.",
    "x-content-type-options":
        "This header is present. It tells browsers not to guess the type of a file.",
    "referrer-policy":
        "This header is present. It limits how much of the page address is shared when a visitor follows a link.",
    "permissions-policy":
        "This header is present. It states limits for browser features such as the camera, microphone, and location.",
}
_WHEN_MISSING = {
    "strict-transport-security":
        "This header is missing. Browsers are not asked to always use a secure connection. On some networks a visitor could be sent to the non-secure version of the site first. This is a missing precaution, not evidence that the site has been broken into.",
    "content-security-policy":
        "This header is missing. The site does not send the browser a list of content that is allowed to load, so the browser has fewer limits on scripts. This is a missing safeguard. It does not show that unwanted scripts are on the page.",
    "x-frame-options":
        "This header is missing. Other websites are not asked to avoid placing this page inside a frame, where a visitor might click something they cannot see. This is one way to reduce that risk. Its absence does not mean this has happened.",
    "x-content-type-options":
        "This header is missing. Browsers are not told to keep the file type the server sends, and some may guess a different type. This header turns that guessing off. A missing header is not proof that a file was misused.",
    "referrer-policy":
        "This header is missing. The site does not say how much of a page address should be shared with other websites, so a full address (which can contain private details) may be sent. This is a privacy safeguard, not a sign that the site is unsafe.",
    "permissions-policy":
        "This header is missing. The site does not state extra limits for features such as the camera, microphone, or location. Browsers still ask the visitor before using those features. This is an optional extra limit, not a sign that those devices are exposed.",
}
_ASSESSMENT_TEXT = {
    "Good":
        "The recommended headers we checked are present, and the page uses a secure connection.",
    "Needs Improvement":
        "One or more recommended protections are missing or limited. Adding them would give visitors extra safety. This is not a statement that the site has been compromised.",
    "Poor":
        "Several recommended protections are missing, or the page is not using a secure connection, so visitors get less help from their browsers. This is not a statement that the site has been hacked.",
}
_NOT_A_BREACH = (
    "A missing header means a recommended browser protection is not turned on. "
    "It does not mean the website has been hacked or is currently under attack."
)


def _limit_text(issue: str) -> str:
    if issue.startswith("HSTS max-age"):
        return (
            "This header is present, but the secure-connection instruction expires in less than six months. "
            f"{issue} Browsers may forget it sooner. This does not mean the site has been compromised."
        )
    known = {
        "HSTS header is malformed (no valid max-age).":
            "This header is present, but the setting is incomplete, so browsers may ignore it. This does not mean the site has been compromised.",
        "CSP allows 'unsafe-inline' or 'unsafe-eval', weakening XSS protection.":
            "This header is present, but it still allows scripts to be written directly into the page. That leaves the browser with less ability to limit unwanted scripts. No unwanted script was found by this scan.",
        "CSP script sources use a broad wildcard/scheme source.":
            "This header is present, but it allows a very wide set of script sources, so it limits less than a tighter rule would. No unwanted script was found by this scan.",
        "Value is not DENY or SAMEORIGIN, so browsers ignore it.":
            "This header is present, but browsers only honor the values DENY and SAMEORIGIN. The current value is ignored. This does not mean another site is embedding the page.",
        "Value must be exactly 'nosniff'.":
            "This header is present, but browsers only honor the exact value nosniff. This does not mean a file was misused.",
        "Policy still sends full URLs to other sites.":
            "This header is present, but the chosen policy can still send full page addresses to other websites. This is a privacy limitation, not evidence of a break-in.",
    }
    return known.get(
        issue,
        "This header is present, but its setting is limited. "
        + issue
        + " This does not mean the site has been compromised.",
    )


def _recommended_fix(name: str, status: str, present: bool) -> str | None:
    advice = RISKS[name][2]
    if status == "covered_by_csp":
        return (
            "No extra header is required for this protection while Content Security Policy "
            "includes frame-ancestors."
        )
    if status == "not_applicable" and present:
        return (
            "Turn on HTTPS and redirect normal web traffic to it. "
            "Browsers ignore this header on pages that are not secure."
        )
    if status == "not_applicable":
        return (
            "Turn on HTTPS and redirect normal web traffic to it. Then send this header. "
            + advice
        )
    if status in ("missing", "weak"):
        return "Ask the site owner or hosting provider to send this header. " + advice
    return None


def _one_header(name: str, check: dict | None, completed: bool) -> dict:
    present = bool(check and check.get("present"))
    status = (check or {}).get("status")
    if not completed:
        result = "Error"
        meaning = "We could not check this header because the website could not be reached."
        fix = None
        value = None
    else:
        result = "Present" if present else "Missing"
        value = check.get("value") if present else None
        if status == "ok":
            meaning = _WHEN_PRESENT[name]
        elif status == "weak":
            meaning = _limit_text(check.get("issue") or "")
        elif status == "covered_by_csp":
            meaning = (
                "This header is missing. Content Security Policy already includes frame-ancestors, "
                "which gives browsers the same kind of frame protection. You do not need both for that purpose. "
                "This is not a sign that the site is unsafe."
            )
        elif status == "not_applicable" and present:
            meaning = (
                "This header is present, but browsers only follow it on secure (HTTPS) pages. "
                "This page was loaded over a normal connection, so the header has no effect yet."
            )
        elif status == "not_applicable":
            meaning = (
                "This header is missing. Browsers only follow it on secure (HTTPS) pages, and this page "
                "was loaded over a normal connection. Turn on HTTPS before relying on this header."
            )
        else:
            meaning = _WHEN_MISSING[name]
        fix = _recommended_fix(name, status, present)
    return {
        "name": _TITLES[name],
        "header": _CANONICAL[name],
        "result": result,
        "current_value": value,
        "what_this_means": meaning,
        "recommended_fix": fix,
    }


def _assessment(checks: list, findings: list) -> str:
    high = any(item.get("severity") == "High" for item in findings)
    problems = [item for item in checks if item.get("status") in ("missing", "weak")]
    medium = [item for item in problems if item.get("severity") in ("Medium", "High")]
    if high or len(medium) >= 2 or len(problems) >= 4:
        return "Poor"
    if problems:
        return "Needs Improvement"
    return "Good"


def _summary_text(domain: str, rows: list, assessment: str, final_url: str | None,
                  response_code: int | None, limited: bool) -> str:
    present = sum(1 for row in rows if row["result"] == "Present")
    missing = sum(1 for row in rows if row["result"] == "Missing")
    missing_names = [row["name"] for row in rows if row["result"] == "Missing"]
    sentences = [
        f"We checked {len(rows)} common security headers for {domain}.",
        f"{present} {'is' if present == 1 else 'are'} present and {missing} {'is' if missing == 1 else 'are'} missing.",
    ]
    if missing_names:
        sentences.append("Missing: " + ", ".join(missing_names) + ".")
    if limited:
        sentences.append("At least one header is present, but its setting is limited.")
    if final_url and urlsplit(final_url).scheme == "https":
        sentences.append("The final page uses HTTPS.")
    elif final_url:
        sentences.append("The final page was reached over a normal HTTP connection, not HTTPS.")
    sentences.append(f"Overall assessment: {assessment}.")
    sentences.append(_ASSESSMENT_TEXT[assessment])
    sentences.append(_NOT_A_BREACH)
    sentences.append("We made one normal request and only read the response headers.")
    if isinstance(response_code, int) and response_code >= 400:
        sentences.append(
            f"The website returned response code {response_code}. The headers above are from that response."
        )
    return " ".join(sentences)


def build_user_report(scan: dict) -> dict:
    """Turn scan_http_headers() output into a report for non-technical readers.

    Does not contact the network and does not change what the scanner decided.
    """
    completed = scan.get("status") == "ok" and bool(scan.get("checks"))
    by_name = {item.get("header"): item for item in scan.get("checks") or []}
    rows = [_one_header(name, by_name.get(name), completed) for name in ORDER]
    message = None
    assessment = None
    if completed:
        assessment = _assessment(scan.get("checks") or [], scan.get("findings") or [])
        limited = any(item.get("status") == "weak" for item in scan.get("checks") or [])
        summary = _summary_text(
            scan.get("domain") or "this website",
            rows,
            assessment,
            scan.get("final_url"),
            scan.get("http_status"),
            limited,
        )
    else:
        error = scan.get("error") if isinstance(scan.get("error"), dict) else {}
        message = error.get("message") or "The scan could not be completed. Please try again."
        summary = message
    return {
        "domain": scan.get("domain"),
        "scanned_url": scan.get("scanned_url"),
        "final_url": scan.get("final_url"),
        "checked_at": scan.get("scanned_at"),
        "response_code": scan.get("http_status"),
        "scan_completed": completed,
        "assessment": assessment,
        "summary": summary,
        "message": message,
        "headers": rows,
    }