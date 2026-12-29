"""TLS certificate helpers: auto-generate self-signed SAN cert via openssl."""
from __future__ import annotations

import ipaddress
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def _find_openssl() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in (
        r"C:\Apps\Strawberry\c\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        r"C:\OpenSSL-Win64\bin\openssl.exe",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def _local_ips() -> list[str]:
    ips: set[str] = {"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("169.254."):
                ips.add(ip)
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return sorted(ips)


def generate_self_signed_cert(
    cert_file: Path,
    key_file: Path,
    extra_sans: list[str] | None = None,
    days: int = 3650,
) -> None:
    """Generate an ECDSA P-256 self-signed TLS certificate with proper SANs."""
    openssl = _find_openssl()
    if not openssl:
        raise RuntimeError(
            "openssl executable not found; provide custom tls.cert_file/tls.key_file or install openssl"
        )

    cert_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.parent.mkdir(parents=True, exist_ok=True)

    san_entries: list[str] = ["DNS:localhost"]
    seen: set[str] = {"DNS:localhost"}

    for ip in _local_ips():
        entry = f"IP:{ip}"
        if entry not in seen:
            san_entries.append(entry)
            seen.add(entry)

    for raw in extra_sans or []:
        raw = raw.strip()
        if not raw:
            continue
        if raw.startswith(("DNS:", "IP:")):
            entry = raw
        else:
            try:
                ipaddress.ip_address(raw)
                entry = f"IP:{raw}"
            except ValueError:
                entry = f"DNS:{raw}"
        if entry not in seen:
            san_entries.append(entry)
            seen.add(entry)

    cnf = (
        "[req]\n"
        "default_bits = 2048\n"
        "prompt = no\n"
        "default_md = sha256\n"
        "x509_extensions = v3_ext\n"
        "distinguished_name = dn\n\n"
        "[dn]\n"
        "CN = wx-bridge\n\n"
        "[v3_ext]\n"
        "basicConstraints = CA:FALSE\n"
        "keyUsage = digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n"
        f"subjectAltName = {', '.join(san_entries)}\n"
    )

    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False, encoding="utf-8") as tf:
        tf.write(cnf)
        cnf_path = Path(tf.name)

    try:
        cmd = [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key_file),
            "-out",
            str(cert_file),
            "-days",
            str(days),
            "-config",
            str(cnf_path),
        ]
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0:
            raise RuntimeError(f"openssl cert generation failed: {res.stderr.strip()}")
    finally:
        try:
            cnf_path.unlink(missing_ok=True)
        except Exception:
            pass


def ensure_tls_files(tls_cfg: dict[str, Any], force_regenerate: bool = False) -> tuple[Path, Path]:
    cert_file = Path(tls_cfg["cert_file"])
    key_file = Path(tls_cfg["key_file"])
    if force_regenerate or not (cert_file.exists() and key_file.exists()):
        if not tls_cfg.get("auto_generate", True) and not force_regenerate:
            raise FileNotFoundError(f"TLS cert/key not found: {cert_file}, {key_file}")
        generate_self_signed_cert(
            cert_file=cert_file,
            key_file=key_file,
            extra_sans=list(tls_cfg.get("extra_sans") or []),
        )
    return cert_file, key_file
