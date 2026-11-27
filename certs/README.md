# Proxy CA certificates (optional)

Seeing `CERTIFICATE_VERIFY_FAILED`? Your network re-signs HTTPS with its own root CA. Get that root CA file from IT and drop it here (`.pem`, `.crt` or `.cer`, text or binary), then restart:

```bash
docker compose restart          # or restart uvicorn when running without Docker
```

Every file here is trusted on top of the standard CAs, for Lakera, Hugging Face and the classifier. Files in this folder are git-ignored.

Still failing? `docker compose run --rm tester python certcheck.py` (or `.venv/bin/python certcheck.py`) shows which CA files were loaded and who signs huggingface.co and api.lakera.ai on this network.
