from __future__ import annotations

import argparse
import errno
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import ipaddress
import json
import re
import socket
import ssl
import sys
import time


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 443
DEFAULT_TIMEOUT = 3.0

STATUS_LINE_RE = re.compile(r"^HTTP/(1\.[01]|2(?:\.0)?)\s+(\d{3})(?:\s+(.*))?$")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
SSH_BANNER_RE = re.compile(r"^SSH-(\d+\.\d+)-(\S+)")
REPLY_CODE_RE = re.compile(r"^(\d{3})([ -])(.*)$")

ALLOWED_TLS_VERSIONS = {"TLSv1.2", "TLSv1.3"}
DEPRECATED_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}

WEAK_CIPHER_PATTERNS = (
    "RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "CBC", "SHA1", "anon",
)

TIMEOUT_ERRNOS = {errno.EAGAIN, errno.ETIMEDOUT, errno.EWOULDBLOCK, 10060, 110, 11}

MIN_RSA_BITS = 2048
MIN_EC_BITS = 224

WEAK_SIG_ALGS = {"md5", "sha1", "md2"}

# OID -> friendly name for signature algorithms (DER parser).
SIG_ALG_OIDS = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}

# OID for public key algorithm identifiers.
RSA_OID = "1.2.840.113549.1.1.1"
EC_OID = "1.2.840.10045.2.1"


@dataclass(frozen=True)
class CheckResult:
    """Result of a single network protocol compliance check."""

    layer: str
    check: str
    status: str  # PASS | WARN | FAIL | SKIP
    detail: str


def infer_protocol(port: int) -> str:
    if port in {443, 8443, 9443}:
        return "https"
    if port in {80, 8000, 8080, 3000, 5000, 9000}:
        return "http"
    if port == 22:
        return "ssh"
    if port in {25, 587}:
        return "smtp"
    if port == 465:
        return "smtps"
    if port == 21:
        return "ftp"
    return "tcp"


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Minimal DER / X.509 helpers (stdlib-only, best effort)
# ---------------------------------------------------------------------------

def _der_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int] | None:
    """Read one DER TLV. Returns (tag, value, next_offset) or None."""
    if offset >= len(data):
        return None
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        return None
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num = first_len & 0x7F
        if num == 0 or offset + num > len(data):
            return None
        length = int.from_bytes(data[offset:offset + num], "big")
        offset += num
    if offset + length > len(data):
        return None
    value = data[offset:offset + length]
    return tag, value, offset + length


def _der_decode_oid(value: bytes) -> str | None:
    if not value:
        return None
    first = value[0]
    arcs = [first // 40, first % 40]
    acc = 0
    for b in value[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
    return ".".join(str(a) for a in arcs)


def _der_children(data: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data):
        item = _der_read_tlv(data, offset)
        if item is None:
            break
        tag, value, offset = item
        out.append((tag, value))
    return out


def _find_oid_in_algorithm_identifier(alg_value: bytes) -> str | None:
    """algorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY }"""
    children = _der_children(alg_value)
    if not children:
        return None
    tag, value = children[0]
    if tag == 0x06:  # OID
        return _der_decode_oid(value)
    return None


def parse_cert_metadata(der_cert: bytes) -> dict:
    """
    Best-effort parse of a DER certificate for signature algorithm and
    public-key size. Returns a dict with optional keys:
      - signature_algorithm: str
      - public_key_algorithm: str
      - public_key_bits: int
    """
    info: dict = {}
    top = _der_read_tlv(der_cert, 0)
    if top is None or top[0] != 0x30:
        return info
    cert_children = _der_children(top[1])
    if len(cert_children) < 3:
        return info

    tbs_tag, tbs_value = cert_children[0]
    if tbs_tag != 0x30:
        return info
    tbs_children = _der_children(tbs_value)

    if len(tbs_children) >= 2:
        sa_tag, sa_value = tbs_children[1]
        if sa_tag == 0x30:
            oid = _find_oid_in_algorithm_identifier(sa_value)
            if oid:
                info["signature_algorithm"] = SIG_ALG_OIDS.get(oid, oid)

    for tag, value in tbs_children:
        if tag != 0x30:
            continue
        spki_children = _der_children(value)
        if len(spki_children) != 2:
            continue
        alg_tag, alg_value = spki_children[0]
        key_tag, key_value = spki_children[1]
        if alg_tag != 0x30 or key_tag != 0x03 or not key_value or key_value[0] != 0x00:
            continue
        oid = _find_oid_in_algorithm_identifier(alg_value)
        if oid not in {RSA_OID, EC_OID}:
            continue
        info["public_key_algorithm"] = "RSA" if oid == RSA_OID else "EC"
        key_bytes = key_value[1:]
        if oid == RSA_OID:
            rsa_seq = _der_read_tlv(key_bytes, 0)
            if rsa_seq and rsa_seq[0] == 0x30:
                rsa_children = _der_children(rsa_seq[1])
                if rsa_children and rsa_children[0][0] == 0x02:
                    modulus = rsa_children[0][1]
                    if modulus and modulus[0] == 0:
                        modulus = modulus[1:]
                    info["public_key_bits"] = len(modulus) * 8
        elif oid == EC_OID:
            if key_bytes and key_bytes[0] == 0x04 and len(key_bytes) >= 3:
                coord_bytes = (len(key_bytes) - 1) // 2
                # Map P-521 coordinate byte length (66 bytes) to 521 bits accurately.
                info["public_key_bits"] = 521 if coord_bytes == 66 else coord_bytes * 8
        break
    return info


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_dns(host: str) -> tuple[list[CheckResult], str | None]:
    results: list[CheckResult] = []
    if is_ip_literal(host):
        addr = ipaddress.ip_address(host)
        scope = "loopback" if addr.is_loopback else ("private" if addr.is_private else "public")
        results.append(
            CheckResult(
                layer="Network",
                check="IP literal syntax",
                status="PASS",
                detail=f"Valid IPv{addr.version} address ({scope}): {addr}",
            )
        )
        return results, str(addr)

    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        results.append(
            CheckResult(
                layer="Network",
                check="DNS resolution",
                status="FAIL",
                detail=f"Failed to resolve {host!r}: {exc}",
            )
        )
        return results, None

    elapsed_ms = (time.perf_counter() - start) * 1000
    ips = sorted({info[4][0] for info in infos})
    ipv4_ips = [ip for ip in ips if ":" not in ip]
    selected_ip = ipv4_ips[0] if ipv4_ips else ips[0]
    results.append(
        CheckResult(
            layer="Network",
            check="DNS resolution",
            status="PASS",
            detail=f"Resolved {host} to {', '.join(ips)} in {elapsed_ms:.2f}ms (using {selected_ip})",
        )
    )
    return results, selected_ip


def check_tcp(ip: str, port: int, timeout: float) -> tuple[list[CheckResult], bool]:
    results: list[CheckResult] = []
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    start = time.perf_counter()
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            err = sock.connect_ex((ip, port))
            elapsed_ms = (time.perf_counter() - start) * 1000
            if err != 0:
                if err in TIMEOUT_ERRNOS:
                    reason = "timed out / filtered"
                elif err in {errno.ECONNREFUSED, 10061}:
                    reason = "refused"
                else:
                    reason = f"failed (errno {err})"
                results.append(
                    CheckResult(
                        layer="Transport",
                        check="TCP handshake",
                        status="FAIL",
                        detail=f"Port {port} on {ip} {reason} after {elapsed_ms:.2f}ms",
                    )
                )
                return results, False

            local_ip, local_port = sock.getsockname()[:2]
            so_err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if so_err != 0:
                results.append(
                    CheckResult(
                        layer="Transport",
                        check="TCP handshake",
                        status="FAIL",
                        detail=f"Socket error after connect: errno {so_err}",
                    )
                )
                return results, False

            results.append(
                CheckResult(
                    layer="Transport",
                    check="TCP handshake",
                    status="PASS",
                    detail=f"Connected {local_ip}:{local_port} -> {ip}:{port} in {elapsed_ms:.2f}ms",
                )
            )
            return results, True
    except OSError as exc:
        results.append(
            CheckResult(
                layer="Transport",
                check="TCP handshake",
                status="FAIL",
                detail=f"Connection error: {exc}",
            )
        )
        return results, False


def check_udp(ip: str, port: int, timeout: float) -> list[CheckResult]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.send(b"")
            try:
                data = sock.recv(512)
                return [
                    CheckResult(
                        layer="Transport",
                        check="UDP probe",
                        status="PASS",
                        detail=f"Received {len(data)}-byte UDP response from {ip}:{port} (service responded)",
                    )
                ]
            except (TimeoutError, socket.timeout):
                return [
                    CheckResult(
                        layer="Transport",
                        check="UDP probe",
                        status="SKIP",
                        detail=(
                            f"No response from {ip}:{port}. UDP is connectionless and services "
                            "typically do not reply to empty datagrams; port state cannot be "
                            "determined by this probe."
                        ),
                    )
                ]
    except OSError as exc:
        return [
            CheckResult(
                layer="Transport",
                check="UDP probe",
                status="FAIL",
                detail=f"UDP send error on {ip}:{port}: {exc}",
            )
        ]


def _parse_cert_expiry(not_after: str) -> tuple[str, int]:
    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    remaining = (expiry - datetime.now(timezone.utc)).days
    if remaining < 0:
        return "FAIL", remaining
    if remaining < 14:
        return "WARN", remaining
    return "PASS", remaining


def _make_ssl_context(verify: bool = True, ca_file: str | None = None) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context(cafile=ca_file)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _server_name_for_sni(host: str) -> str | None:
    return None if is_ip_literal(host) else host


def _is_weak_cipher(name: str) -> bool:
    upper = name.upper()
    return any(pattern in upper for pattern in WEAK_CIPHER_PATTERNS)


def _inspect_certificate_der(der_cert: bytes) -> list[CheckResult]:
    results: list[CheckResult] = []
    meta = parse_cert_metadata(der_cert)
    if not meta:
        results.append(
            CheckResult(
                layer="Security",
                check="TLS certificate key/signature",
                status="SKIP",
                detail="Could not parse certificate DER for key-size/signature inspection",
            )
        )
        return results

    sig_alg = meta.get("signature_algorithm")
    if sig_alg:
        weak = any(weak_alg in sig_alg.lower() for weak_alg in WEAK_SIG_ALGS)
        results.append(
            CheckResult(
                layer="Security",
                check="TLS certificate signature",
                status="FAIL" if weak else "PASS",
                detail=f"Signature algorithm: {sig_alg}",
            )
        )

    pk_alg = meta.get("public_key_algorithm")
    pk_bits = meta.get("public_key_bits")
    if pk_alg and pk_bits:
        if pk_alg == "RSA":
            status = "PASS" if pk_bits >= MIN_RSA_BITS else "FAIL"
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS certificate key size",
                    status=status,
                    detail=f"RSA public key: {pk_bits} bits (minimum {MIN_RSA_BITS})",
                )
            )
        elif pk_alg == "EC":
            status = "PASS" if pk_bits >= MIN_EC_BITS else "FAIL"
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS certificate key size",
                    status=status,
                    detail=f"EC public key: {pk_bits} bits (minimum {MIN_EC_BITS})",
                )
            )
    return results


def check_tls(
    host: str,
    ip: str,
    port: int,
    timeout: float,
    ca_file: str | None = None,
    enumerate_ciphers: bool = False,
) -> tuple[list[CheckResult], bool]:
    results: list[CheckResult] = []
    verified = False
    server_name = _server_name_for_sni(host)
    version = "unknown"
    cipher = None
    cert: dict = {}
    der_cert: bytes | None = None

    try:
        ctx = _make_ssl_context(verify=True, ca_file=ca_file)
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
                verified = True
                version = tls_sock.version() or "unknown"
                cipher = tls_sock.cipher()
                cert = tls_sock.getpeercert() or {}
                try:
                    der_cert = tls_sock.getpeercert(binary_form=True)
                except (ValueError, ssl.SSLError):
                    der_cert = None
    except ssl.SSLCertVerificationError as exc:
        results.append(
            CheckResult(
                layer="Security",
                check="TLS certificate trust",
                status="FAIL",
                detail=f"Certificate verification failed: {exc.verify_message}",
            )
        )
        try:
            unverified_ctx = _make_ssl_context(verify=False)
            with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
                with unverified_ctx.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
                    version = tls_sock.version() or "unknown"
                    cipher = tls_sock.cipher()
                    cert = {}
                    try:
                        der_cert = tls_sock.getpeercert(binary_form=True)
                    except (ValueError, ssl.SSLError):
                        der_cert = None
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS handshake (unverified)",
                    status="WARN",
                    detail=(
                        "Certificate trust failed; subsequent protocol/cipher observations "
                        "were made on an UNVERIFIED connection and do not imply trust."
                    ),
                )
            )
        except (ssl.SSLError, OSError) as inner_exc:
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS handshake",
                    status="FAIL",
                    detail=f"TLS handshake failed: {inner_exc}",
                )
            )
            return results, False
    except (ssl.SSLError, TimeoutError, OSError) as exc:
        results.append(
            CheckResult(
                layer="Security",
                check="TLS handshake",
                status="FAIL",
                detail=f"TLS handshake failed: {exc}",
            )
        )
        return results, False

    if verified:
        results.append(
            CheckResult(
                layer="Security",
                check="TLS certificate trust",
                status="PASS",
                detail="Certificate chain and hostname verified",
            )
        )

    if version in ALLOWED_TLS_VERSIONS:
        results.append(
            CheckResult(
                layer="Security",
                check="TLS protocol version",
                status="PASS",
                detail=f"Negotiated {version}",
            )
        )
    elif version in DEPRECATED_TLS_VERSIONS:
        results.append(
            CheckResult(
                layer="Security",
                check="TLS protocol version",
                status="FAIL",
                detail=f"Deprecated protocol negotiated: {version} (use TLSv1.2 or TLSv1.3)",
            )
        )
    else:
        results.append(
            CheckResult(
                layer="Security",
                check="TLS protocol version",
                status="WARN",
                detail=f"Unrecognized TLS version: {version}",
            )
        )

    if cipher:
        cipher_name, _, bits = cipher
        weak = _is_weak_cipher(cipher_name)
        bit_ok = (bits or 0) >= 128
        if weak:
            status = "FAIL"
            detail = f"{cipher_name} ({bits} bits) — weak cipher suite"
        elif not bit_ok:
            status = "WARN"
            detail = f"{cipher_name} ({bits} bits) — below 128-bit strength"
        else:
            status = "PASS"
            detail = f"{cipher_name} ({bits} bits)"
        results.append(
            CheckResult(
                layer="Security",
                check="TLS cipher suite",
                status=status,
                detail=detail,
            )
        )

    not_after = cert.get("notAfter")
    if not_after:
        try:
            exp_status, days_left = _parse_cert_expiry(not_after)
            msg = (
                f"Certificate expired {-days_left} day(s) ago ({not_after})"
                if days_left < 0
                else f"Expires in {days_left} day(s) ({not_after})"
            )
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS certificate expiry",
                    status=exp_status,
                    detail=msg,
                )
            )
        except ValueError:
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS certificate expiry",
                    status="WARN",
                    detail=f"Could not parse expiry timestamp: {not_after}",
                )
            )

    if der_cert:
        results.extend(_inspect_certificate_der(der_cert))

    if enumerate_ciphers:
        results.extend(_enumerate_ciphers(ip, port, timeout, server_name))

    return results, True


def _enumerate_ciphers(ip: str, port: int, timeout: float, server_name: str | None) -> list[CheckResult]:
    weak_suites = [
        "RC4-SHA",
        "DES-CBC3-SHA",
        "AES128-SHA",
        "AES256-SHA",
        "ECDHE-RSA-AES128-SHA",
    ]
    results: list[CheckResult] = []
    tested = 0
    for suite in weak_suites:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.set_ciphers(f"{suite}:@SECLEVEL=0")
        except ssl.SSLError:
            continue
        tested += 1
        try:
            with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
                    negotiated = tls_sock.cipher()
            if negotiated:
                results.append(
                    CheckResult(
                        layer="Security",
                        check="TLS weak cipher enumeration",
                        status="FAIL",
                        detail=f"Server accepts weak cipher suite: {negotiated[0]} ({negotiated[2]} bits)",
                    )
                )
        except (ssl.SSLError, OSError):
            continue

    if not results:
        if tested == 0:
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS weak cipher enumeration",
                    status="SKIP",
                    detail="Local OpenSSL build does not support any of the weak cipher suites to probe",
                )
            )
        else:
            results.append(
                CheckResult(
                    layer="Security",
                    check="TLS weak cipher enumeration",
                    status="PASS",
                    detail=f"None of the {tested} tested weak cipher suites were accepted",
                )
            )
    return results


def _format_host_header(host: str, port: int, use_tls: bool) -> str:
    default_port = 443 if use_tls else 80
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return formatted_host if port == default_port else f"{formatted_host}:{port}"


def _read_http_head(sock: socket.socket, max_bytes: int = 16384) -> bytes:
    buf = bytearray()
    while len(buf) < max_bytes:
        try:
            chunk = sock.recv(4096)
        except (TimeoutError, socket.timeout):
            break
        if not chunk:
            break
        buf.extend(chunk)
        if b"\r\n\r\n" in buf:
            break
    return bytes(buf)


def _send_http_probe(
    host: str,
    ip: str,
    port: int,
    timeout: float,
    method: str,
    use_tls: bool,
    ca_file: str | None,
) -> bytes:
    host_header = _format_host_header(host, port, use_tls)
    request_bytes = (
        f"{method} / HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: ProtocolChecker/1.1\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")

    raw_sock = socket.create_connection((ip, port), timeout=timeout)
    if use_tls:
        server_name = _server_name_for_sni(host)
        ctx = _make_ssl_context(verify=True, ca_file=ca_file)
        try:
            sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=server_name)
        except ssl.SSLCertVerificationError:
            raw_sock.close()
            retry_sock = socket.create_connection((ip, port), timeout=timeout)
            try:
                sock = _make_ssl_context(verify=False).wrap_socket(
                    retry_sock, server_hostname=server_name
                )
            except Exception:
                retry_sock.close()
                raise
        except Exception:
            raw_sock.close()
            raise
    else:
        sock = raw_sock

    with sock:
        sock.settimeout(timeout)
        sock.sendall(request_bytes)
        return _read_http_head(sock)


def check_http(
    host: str,
    ip: str,
    port: int,
    timeout: float,
    use_tls: bool = False,
    ca_file: str | None = None,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    try:
        raw_resp = _send_http_probe(host, ip, port, timeout, "HEAD", use_tls, ca_file)
        if raw_resp:
            first_line = raw_resp.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            head_match = STATUS_LINE_RE.match(first_line)
            if head_match and head_match.group(2) in {"405", "501"}:
                raw_resp = _send_http_probe(host, ip, port, timeout, "GET", use_tls, ca_file)
    except (ssl.SSLError, TimeoutError, OSError) as exc:
        return [
            CheckResult(
                layer="Application",
                check="HTTP request/response",
                status="FAIL",
                detail=f"HTTP probe failed: {exc}",
            )
        ]

    if not raw_resp:
        return [
            CheckResult(
                layer="Application",
                check="HTTP request/response",
                status="FAIL",
                detail="Server closed connection without sending an HTTP response",
            )
        ]

    head_bytes = raw_resp.split(b"\r\n\r\n", 1)[0]
    crlf_ok = b"\r\n\r\n" in raw_resp
    results.append(
        CheckResult(
            layer="Application",
            check="HTTP line endings (RFC 9112)",
            status="PASS" if crlf_ok else "WARN",
            detail="Proper CRLF header terminator detected" if crlf_ok else "Missing standard CRLFCRLF terminator",
        )
    )

    lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
    status_line = lines[0]
    match = STATUS_LINE_RE.match(status_line)
    if not match:
        results.append(
            CheckResult(
                layer="Application",
                check="HTTP status line",
                status="FAIL",
                detail=f"Invalid HTTP status line: {status_line!r}",
            )
        )
        return results

    version, code, reason = match.group(1), match.group(2), (match.group(3) or "").strip()
    results.append(
        CheckResult(
            layer="Application",
            check="HTTP status line",
            status="PASS",
            detail=f"HTTP/{version} {code} {reason}".strip(),
        )
    )

    headers: dict[str, str] = {}
    malformed: list[str] = []
    for line in lines[1:]:
        if ":" not in line:
            malformed.append(line)
            continue
        name, value = line.split(":", 1)
        if not HEADER_NAME_RE.match(name) or "\n" in value or "\r" in value:
            malformed.append(line)
            continue
        headers[name.lower()] = value.strip()

    if malformed:
        results.append(
            CheckResult(
                layer="Application",
                check="HTTP header syntax",
                status="FAIL",
                detail=f"Found {len(malformed)} malformed header line(s)",
            )
        )
    else:
        results.append(
            CheckResult(
                layer="Application",
                check="HTTP header syntax",
                status="PASS",
                detail=f"Parsed {len(headers)} valid header(s)",
            )
        )

    if "content-length" in headers:
        cl_val = headers["content-length"]
        if cl_val.isdigit():
            results.append(
                CheckResult(
                    layer="Application",
                    check="Content-Length header",
                    status="PASS",
                    detail=f"Valid integer value: {cl_val}",
                )
            )
        else:
            results.append(
                CheckResult(
                    layer="Application",
                    check="Content-Length header",
                    status="FAIL",
                    detail=f"Invalid Content-Length value: {cl_val!r}",
                )
            )

    recommended = ["x-content-type-options", "x-frame-options", "content-security-policy"]
    if use_tls:
        recommended.append("strict-transport-security")
    missing = [h for h in recommended if h not in headers]
    if missing:
        results.append(
            CheckResult(
                layer="Application",
                check="HTTP security headers",
                status="WARN",
                detail=f"Missing recommended header(s): {', '.join(missing)}",
            )
        )
    else:
        results.append(
            CheckResult(
                layer="Application",
                check="HTTP security headers",
                status="PASS",
                detail="All recommended security headers present",
            )
        )

    try:
        trace_resp = _send_http_probe(host, ip, port, timeout, "TRACE", use_tls, ca_file)
        if trace_resp:
            trace_line = trace_resp.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            tmatch = STATUS_LINE_RE.match(trace_line)
            if tmatch and tmatch.group(2) == "200":
                results.append(
                    CheckResult(
                        layer="Application",
                        check="HTTP TRACE method",
                        status="WARN",
                        detail="Server appears to allow TRACE (possible Cross-Site Tracing exposure)",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        layer="Application",
                        check="HTTP TRACE method",
                        status="PASS",
                        detail=f"TRACE not allowed (status {tmatch.group(2) if tmatch else 'unknown'})",
                    )
                )
    except (ssl.SSLError, TimeoutError, OSError):
        pass

    return results


def check_banner_protocol(ip: str, port: int, protocol: str, timeout: float) -> list[CheckResult]:
    max_banner = 4096
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            chunks: list[bytes] = []
            total = 0
            while total < max_banner:
                try:
                    chunk = sock.recv(1024)
                except (TimeoutError, socket.timeout):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if b"\r\n" in chunk:
                    break
            raw = b"".join(chunks)
    except (TimeoutError, OSError) as exc:
        return [
            CheckResult(
                layer="Application",
                check=f"{protocol.upper()} greeting",
                status="FAIL",
                detail=f"Failed to read banner: {exc}",
            )
        ]

    if not raw:
        return [
            CheckResult(
                layer="Application",
                check=f"{protocol.upper()} greeting",
                status="FAIL",
                detail="Server closed connection without sending a greeting",
            )
        ]

    has_crlf = b"\r\n" in raw
    truncated = total >= max_banner
    first_line = raw.decode("utf-8", errors="replace").splitlines()[0].strip()

    if protocol == "ssh":
        match = SSH_BANNER_RE.match(first_line)
        if not match:
            return [
                CheckResult(
                    layer="Application",
                    check="SSH banner (RFC 4253)",
                    status="FAIL",
                    detail=f"Invalid SSH identification string: {first_line!r}",
                )
            ]
        ssh_ver = match.group(1)
        status = "PASS" if ssh_ver.startswith("2.") else "FAIL"
        detail = first_line + ("" if status == "PASS" else " (SSH 1.x is deprecated)")
        if truncated:
            detail += " [banner truncated at 4KB]"
        return [
            CheckResult(
                layer="Application",
                check="SSH banner (RFC 4253)",
                status=status,
                detail=detail,
            )
        ]

    match = REPLY_CODE_RE.match(first_line)
    if not match or match.group(1) != "220":
        return [
            CheckResult(
                layer="Application",
                check=f"{protocol.upper()} greeting",
                status="FAIL",
                detail=f"Expected 220 greeting, got: {first_line!r}",
            )
        ]

    status = "PASS" if has_crlf else "WARN"
    detail = first_line + ("" if has_crlf else " (missing CRLF line ending)")
    if truncated:
        detail += " [banner truncated at 4KB]"
    return [
        CheckResult(
            layer="Application",
            check=f"{protocol.upper()} greeting",
            status=status,
            detail=detail,
        )
    ]


def run_protocol_checks(
    host: str,
    port: int,
    protocol: str = "auto",
    timeout: float = DEFAULT_TIMEOUT,
    ca_file: str | None = None,
    enumerate_ciphers: bool = False,
) -> list[CheckResult]:
    """Run layered protocol compliance checks against a target host and port."""
    if port < 1 or port > 65535:
        raise ValueError(f"Port must be between 1 and 65535, got {port}.")
    if timeout <= 0:
        raise ValueError("Timeout must be greater than 0.")

    resolved_proto = infer_protocol(port) if protocol == "auto" else protocol.lower()
    results, ip = check_dns(host)
    if ip is None:
        return results

    if resolved_proto == "udp":
        results.extend(check_udp(ip, port, timeout))
        return results

    tcp_results, connected = check_tcp(ip, port, timeout)
    results.extend(tcp_results)
    if not connected:
        return results

    if resolved_proto in {"https", "tls", "smtps"}:
        tls_results, _ = check_tls(
            host,
            ip,
            port,
            timeout,
            ca_file=ca_file,
            enumerate_ciphers=enumerate_ciphers,
        )
        results.extend(tls_results)
        if resolved_proto == "https":
            results.extend(check_http(host, ip, port, timeout, use_tls=True, ca_file=ca_file))
    elif resolved_proto == "http":
        results.extend(check_http(host, ip, port, timeout, use_tls=False))
    elif resolved_proto in {"ssh", "smtp", "ftp"}:
        results.extend(check_banner_protocol(ip, port, resolved_proto, timeout))
    else:
        results.append(
            CheckResult(
                layer="Application",
                check="Application protocol",
                status="SKIP",
                detail="No application-layer check selected (TCP mode)",
            )
        )

    return results


def overall_verdict(results: list[CheckResult]) -> tuple[str, int]:
    """Return (verdict_label, exit_code) from a list of CheckResult items."""
    has_fail = any(r.status == "FAIL" for r in results)
    has_warn = any(r.status == "WARN" for r in results)
    if has_fail:
        return "NON-COMPLIANT", 1
    if has_warn:
        return "COMPLIANT WITH WARNINGS", 0
    return "COMPLIANT", 0


def format_report(host: str, port: int, protocol: str, results: list[CheckResult]) -> str:
    """Format check results into a readable protocol compliance report."""
    verdict, _ = overall_verdict(results)
    counts = {s: sum(1 for r in results if r.status == s) for s in ("PASS", "WARN", "FAIL", "SKIP")}
    lines = [
        f"Protocol Compliance Report: {host}:{port} ({protocol})",
        "=" * 78,
    ]
    for r in results:
        lines.append(f"[{r.status:<4}] {r.layer:<11} | {r.check:<28} | {r.detail}")
    lines.extend([
        "=" * 78,
        f"Summary: {counts['PASS']} passed, {counts['WARN']} warnings, "
        f"{counts['FAIL']} failed, {counts['SKIP']} skipped -> {verdict}",
    ])
    return "\n".join(lines)


def _prompt_inputs() -> tuple[str, int, str, str | None, bool]:
    try:
        raw_host = input(f"Target host/IP [{DEFAULT_HOST}]: ").strip() or DEFAULT_HOST
        raw_port = input(f"Target port [{DEFAULT_PORT}]: ").strip() or str(DEFAULT_PORT)
        raw_proto = input("Protocol (auto/tcp/udp/tls/http/https/ssh/smtp/smtps/ftp) [auto]: ").strip() or "auto"
        raw_ca = input("CA cert path for self-signed TLS (optional): ").strip() or None
        raw_enum = input("Enumerate TLS ciphers? (y/N): ").strip().lower() in {"y", "yes"}
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(0)
    return raw_host, int(raw_port), raw_proto, raw_ca, raw_enum


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check whether a network connection conforms to network protocols."
    )
    parser.add_argument("host", nargs="?", default=None, help=f"Target hostname or IP (default: {DEFAULT_HOST})")
    parser.add_argument("port", nargs="?", type=int, default=None, help=f"Target port (default: {DEFAULT_PORT})")
    parser.add_argument(
        "-P",
        "--protocol",
        choices=["auto", "tcp", "udp", "tls", "http", "https", "ssh", "smtp", "smtps", "ftp"],
        default="auto",
        help="Protocol profile to validate (default: auto)",
    )
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--ca-file", default=None, help="Path to CA bundle/cert PEM for TLS verification")
    parser.add_argument("--enumerate-ciphers", action="store_true", help="Probe TLS cipher suites")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args(argv)

    if args.host is None and args.port is None and sys.stdin.isatty():
        try:
            host, port, protocol, ca_file, enumerate_ciphers = _prompt_inputs()
        except ValueError:
            print("Error: Port must be an integer between 1 and 65535.", file=sys.stderr)
            return 2
    else:
        host = args.host or DEFAULT_HOST
        port = args.port if args.port is not None else DEFAULT_PORT
        protocol = args.protocol
        ca_file = args.ca_file
        enumerate_ciphers = args.enumerate_ciphers

    resolved_proto = infer_protocol(port) if protocol == "auto" else protocol
    try:
        results = run_protocol_checks(
            host=host,
            port=port,
            protocol=resolved_proto,
            timeout=args.timeout,
            ca_file=ca_file,
            enumerate_ciphers=enumerate_ciphers,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    verdict, exit_code = overall_verdict(results)
    if args.json:
        print(
            json.dumps(
                {
                    "host": host,
                    "port": port,
                    "protocol": resolved_proto,
                    "verdict": verdict,
                    "checks": [asdict(r) for r in results],
                },
                indent=2,
            )
        )
    else:
        print(format_report(host, port, resolved_proto, results))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
