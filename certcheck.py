"""Diagnose CERTIFICATE_VERIFY_FAILED: which CA files the app trusts, and who signs HTTPS on this network.
Docker:  docker compose run --rm tester python certcheck.py
Local:   .venv/bin/python certcheck.py
"""
import os
import socket
import ssl
import tempfile

import tls

files = tls.ca_files()
print("CA files in certs/:", ", ".join(p.name for p in files) if files else "none (only the standard CAs are trusted)")
if os.environ.get("SSL_CERT_FILE"):
    print("SSL_CERT_FILE =", os.environ["SSL_CERT_FILE"], "(replaces the standard CAs)")
ctx = tls.context()

for host in ("huggingface.co", "api.lakera.ai"):
    raw = ssl.create_default_context(); raw.check_hostname = False; raw.verify_mode = ssl.CERT_NONE
    with raw.wrap_socket(socket.create_connection((host, 443), timeout=10), server_hostname=host) as s:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as t:
            t.write(ssl.DER_cert_to_PEM_cert(s.getpeercert(True)))
    issuer = ", ".join(f"{k}={v}" for rdn in ssl._ssl._test_decode_cert(t.name)["issuer"] for k, v in rdn)  # ponytail: private stdlib helper
    try:
        ctx.wrap_socket(socket.create_connection((host, 443), timeout=10), server_hostname=host).close()
        ok = "OK"
    except ssl.SSLError as e:
        ok = f"FAILS ({e.reason}): drop the root CA of the signer below into certs/"
    print(f"{host}: {ok}\n  certificate signed by: {issuer}")
