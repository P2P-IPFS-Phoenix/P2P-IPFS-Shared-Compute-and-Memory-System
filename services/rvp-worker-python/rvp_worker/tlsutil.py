"""Optional TLS for the node HTTP API (v0.4 MITM hardening, ADR-020).

LAN research deployments often have no CA. A self-signed certificate plus
fingerprint pinning (announced in the signed service announcement) still
defeats passive sniffing and active MITM: the client pins the fingerprint
from the Ed25519-signed announcement, so a MITM cannot substitute its own
certificate without breaking the pin.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import ssl


def generate_self_signed(
    cert_path: str, key_path: str, *, hostname: str = "localhost",
    extra_ips: list[str] | None = None, days: int = 825,
) -> str:
    """Generate a self-signed cert/key pair (key 0600). Returns the SHA-256
    fingerprint (colon hex) for pinning/announcement."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    san: list[x509.GeneralName] = [x509.DNSName(hostname), x509.DNSName("localhost")]
    san.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    for ip in extra_ips or []:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(ip)))
        except ValueError:
            san.append(x509.DNSName(ip))
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .sign(key, hashes.SHA256())
    )
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    return cert_fingerprint(cert_path)


def cert_fingerprint(cert_path: str) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    with open(cert_path, "rb") as fh:
        cert = x509.load_pem_x509_certificate(fh.read())
    digest = cert.fingerprint(hashes.SHA256()).hex()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2)).upper()


def server_ssl_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_path, key_path)
    return ctx
