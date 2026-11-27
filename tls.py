"""TLS trust: the standard CAs plus any CA file dropped into certs/ (for corporate proxies that re-sign HTTPS)."""
import os
import ssl
from pathlib import Path

import certifi

CERTS = Path(__file__).with_name("certs")


def ca_files() -> list[Path]:
    return sorted(p for p in CERTS.glob("*") if p.suffix.lower() in (".pem", ".crt", ".cer"))


def context() -> ssl.SSLContext:
    """certifi (or SSL_CERT_FILE / SSL_CERT_DIR if set) plus every PEM or DER file in certs/."""
    ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or certifi.where(),
                                     capath=os.environ.get("SSL_CERT_DIR") or None)
    for p in ca_files():
        b = p.read_bytes()
        try:
            ctx.load_verify_locations(cadata=b.decode() if b"-----BEGIN" in b else b)  # str = PEM, bytes = DER
        except (ssl.SSLError, ValueError) as e:
            raise SystemExit(f"certs/{p.name} is not a CA certificate ({e}). Remove it or ask IT for the root CA file.")
    return ctx
