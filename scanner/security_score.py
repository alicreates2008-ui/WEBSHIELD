
"""WEBSHIELD Security Score Engine."""

HEADER_WEIGHTS = {
    "strict-transport-security": 15,
    "content-security-policy": 15,
    "x-frame-options": 10,
    "x-content-type-options": 10,
    "referrer-policy": 10,
}

SSL_WEIGHTS = {
    "certificate_valid": 15,
    "hostname_verified": 10,
    "certificate_expiry": 10,
    "tls_protocol": 5,
}

TOTAL_WEIGHT = 100
MINIMUM_COVERAGE = 80


def _rating(score):
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Needs Improvement"
    return "Poor"


def _weak_credit(severity):
    return {
        "High": 0.25,
        "Medium": 0.50,
        "Low": 0.75,
        "Informational": 1.0,
    }.get(severity, 0.50)


def calculate_security_score(ssl_scan: dict, header_scan: dict) -> dict:
    earned = 0.0
    assessed = 0.0
    findings = []

    # SSL assessment
    ssl_status = ssl_scan.get("status")

    if ssl_status in ("ok", "certificate_error"):

        valid = ssl_scan.get("certificate_valid")

        if isinstance(valid, bool):
            weight = SSL_WEIGHTS["certificate_valid"]
            assessed += weight

            if valid:
                earned += weight
            else:
                findings.append(
                    "The SSL certificate could not be verified."
                )

        hostname = ssl_scan.get("hostname_verified")

        if isinstance(hostname, bool):
            weight = SSL_WEIGHTS["hostname_verified"]
            assessed += weight

            if hostname:
                earned += weight
            else:
                findings.append(
                    "The SSL certificate hostname does not match."
                )

        certificate = ssl_scan.get("certificate") or {}
        days = certificate.get("days_remaining")

        if isinstance(days, (int, float)):
            weight = SSL_WEIGHTS["certificate_expiry"]
            assessed += weight

            if days > 30:
                earned += weight
            elif days > 7:
                earned += weight * 0.5
                findings.append(
                    "The SSL certificate expires within 30 days."
                )
            else:
                findings.append(
                    "The SSL certificate is expired or close to expiry."
                )

        protocol = ssl_scan.get("protocol")

        if protocol:
            weight = SSL_WEIGHTS["tls_protocol"]
            assessed += weight

            if protocol in ("TLSv1.2", "TLSv1.3"):
                earned += weight
            else:
                findings.append(
                    f"The website uses an older TLS protocol: {protocol}."
                )

    # HTTP security headers assessment
    if header_scan.get("status") == "ok":

        checks = header_scan.get("checks") or []
        by_name = {
            item.get("header"): item
            for item in checks
        }

        for name, weight in HEADER_WEIGHTS.items():

            check = by_name.get(name)

            if not check:
                continue

            status = check.get("status")

            if status not in (
                "ok",
                "covered_by_csp",
                "weak",
                "missing",
                "not_applicable",
            ):
                continue

            assessed += weight

            if status in ("ok", "covered_by_csp"):
                earned += weight

            elif status == "weak":
                earned += weight * _weak_credit(
                    check.get("severity")
                )
                findings.append(
                    check.get("issue")
                    or f"{name} has a weak configuration."
                )

            elif status == "missing":
                findings.append(
                    f"The {name} security header is missing."
                )

            elif status == "not_applicable":
                findings.append(
                    f"The {name} header is not effective on this page."
                )

    coverage = round((assessed / TOTAL_WEIGHT) * 100)

    # Do not produce a misleading score from incomplete scans.
    if coverage < MINIMUM_COVERAGE:
        return {
            "score": None,
            "rating": "Insufficient Data",
            "coverage": coverage,
            "scan_complete": False,
            "summary": (
                f"Only {coverage}% of the security assessment "
                "could be completed. More scan results are required "
                "before a reliable score can be calculated."
            ),
            "findings": findings,
        }

    score = round((earned / assessed) * 100)
    rating = _rating(score)

    if coverage < 100:
        summary = (
            f"The available checks indicate {rating.lower()} security "
            f"configuration. Assessment coverage is {coverage}%. "
            "Some security checks could not be verified."
        )

    elif score >= 90:
        summary = (
            "Your website has an excellent security configuration. "
            "Continue monitoring it and keep its security settings updated."
        )

    elif score >= 75:
        summary = (
            "Your website has a good security configuration. "
            "Some improvements are recommended to strengthen its protection."
        )

    elif score >= 50:
        summary = (
            "Your website needs security improvements. "
            "Review the findings and address the identified weaknesses."
        )

    else:
        summary = (
            "Your website has significant security weaknesses. "
            "Urgent improvements are recommended."
        )

    return {
        "score": score,
        "rating": rating,
        "coverage": coverage,
        "scan_complete": coverage == 100,
        "summary": summary,
        "findings": findings,
    }
