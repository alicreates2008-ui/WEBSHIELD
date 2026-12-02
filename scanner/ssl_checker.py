"""SSL/TLS certificate checker (standard library only).

Certificate verification is ALWAYS ON. If a certificate is expired, self-signed
or issued for another hostname, Python refuses the connection; we report the
reason instead of bypassing the check.
"""
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone

# One DNS label: letters/digits/hyphens, not starting or ending with a hyphen.
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# OpenSSL verify codes -> friendly explanation.
_VERIFY_CODES = {
    10: "expired",
    9: "not_yet_valid",
    18: "self_signed",
    19: "self_signed_in_chain",
    20: "untrusted_issuer",
    21: "untrusted_issuer",
    62: "hostname_mismatch",
}


class InvalidDomain(ValueError):
    """Raised when the user-supplied domain is not acceptable."""


def normalize_domain(raw: str) -> str:
    """Turn user input into a clean hostname, or raise InvalidDomain."""
    d = (raw or "").strip().lower()
    d = re.sub(r"^https?://", "", d)       # allow pasted URLs
    d = d.split("/")[0].split("?")[0].rstrip(".")
    if ":" in d:                            # drop a :port suffix
        d = d.split(":")[0]
    if not d or len(d) > 253:
        raise InvalidDomain("Domain is empty or too long.")
    try:
        ipaddress.ip_address(d)
    except ValueError:
        pass
    else:
        raise InvalidDomain("Please enter a domain name, not an IP address.")
    try:
        d = d.encode("idna").decode("ascii")   # support international domains
    except UnicodeError:
        raise InvalidDomain("Domain contains invalid characters.")
    labels = d.split(".")
    if len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        raise InvalidDomain("That does not look like a valid domain name.")
    return d


def resolve_public_ip(domain: str, port: int) -> str:
    """Resolve the domain and refuse private/internal addresses (SSRF protection).

    We connect to the returned IP itself, so the address checked here is the
    address used (prevents DNS rebinding between check and connect).
    Raises socket.gaierror if the domain cannot be resolved.
    """
    infos = socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)
    ips = {i[4][0] for i in infos}
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if not addr.is_global or addr.is_multicast:
            raise InvalidDomain("Domain resolves to a private or internal address; scan refused.")
    return sorted(ips)[0]


def _flatten_name(name) -> dict:
    """getpeercert() gives ((('commonName','x'),), ...) -> {'commonName': 'x'}"""
    return {k: v for rdn in name for (k, v) in rdn}


def parse_certificate(cert: dict, now: datetime | None = None) -> dict:
    """Extract the fields we report from a getpeercert() dict."""
    now = now or datetime.now(timezone.utc)
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
    return {
        "subject": _flatten_name(cert.get("subject", ())),
        "issuer": _flatten_name(cert.get("issuer", ())),
        "serial_number": cert.get("serialNumber"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - now).days,
        "expired": not_after < now,
        "subject_alt_names": [v for (k, v) in cert.get("subjectAltName", ()) if k == "DNS"],
    }


def check_ssl(domain: str, port: int = 443, timeout: float = 10.0) -> dict:
    """Run the check. Raises InvalidDomain for bad input; every other
    problem is returned inside the result dictionary."""
    host = normalize_domain(domain)
    result = {
        "domain": host, "port": port,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "status": "ok",              # ok | certificate_error | connection_error
        "certificate_valid": False,
        "hostname_verified": None,   # True / False / None (unknown)
        "certificate": None, "protocol": None, "cipher": None, "error": None,
    }

    try:
        ip = resolve_public_ip(host, port)
    except socket.gaierror:
        result.update(status="connection_error",
                      error={"code": "dns_failure", "message": "The domain could not be resolved."})
        return result

    context = ssl.create_default_context()   # verification + hostname check ON
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                result["certificate"] = parse_certificate(tls.getpeercert())
                result["protocol"] = tls.version()
                result["cipher"] = tls.cipher()[0]
                result["certificate_valid"] = True
                result["hostname_verified"] = True
    except ssl.SSLCertVerificationError as e:
        code = _VERIFY_CODES.get(e.verify_code, "verification_failed")
        result.update(
            status="certificate_error",
            hostname_verified=False if code == "hostname_mismatch" else None,
            error={"code": code, "message": e.verify_message or str(e)},
        )
    except ssl.SSLError as e:
        result.update(status="connection_error", error={"code": "tls_error", "message": str(e)})
    except socket.timeout:
        result.update(status="connection_error",
                      error={"code": "timeout", "message": f"No response within {timeout:.0f} seconds."})
    except OSError as e:
        result.update(status="connection_error", error={"code": "connection_failed", "message": str(e)})
    return result