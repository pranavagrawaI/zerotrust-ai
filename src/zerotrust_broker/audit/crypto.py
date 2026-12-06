"""Cryptographic primitives for ZeroTrust AI's tamper-evident Audit Trail.

Implements canonical UTF-8 JSON serialization, domain-separated SHA-256 record
hashing, per-record Ed25519 signing/verification, signed Anchored Head creation,
and atomic file replacement.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GENESIS_PREV_HASH: str = "0" * 64
RECORD_DOMAIN: bytes = b"ztai-audit-v1:record:"
HEAD_DOMAIN: bytes = b"ztai-audit-v1:head:"
DEFAULT_KEY_PATH: Path = Path("/var/lib/zerotrust/audit_signing.key")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with millisecond precision."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_json(obj: Any) -> bytes:
    """Serialize obj to deterministic UTF-8 JSON bytes suitable for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of data."""
    return hashlib.sha256(data).hexdigest()


def public_key_raw_bytes(pub: Ed25519PublicKey) -> bytes:
    """Return the raw 32-byte Ed25519 public key encoding."""
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def compute_key_id(pub: Ed25519PublicKey) -> str:
    """Return first 16 lowercase hex chars of SHA-256(raw_ed25519_public_key)."""
    return hashlib.sha256(public_key_raw_bytes(pub)).hexdigest()[:16]


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    mode: int | None = None,
    fsync: bool = False,
) -> None:
    """Atomically write bytes to path using a temp file in the same directory and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        if mode is not None:
            os.chmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_or_create_private_key(key_path: Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key PEM from key_path, generating one (mode 0600) if absent."""
    if key_path.exists():
        loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise TypeError(f"Expected Ed25519 private key at {key_path}, got {type(loaded).__name__}")
        return loaded

    private_key = Ed25519PrivateKey.generate()
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    atomic_write_bytes(key_path, pem_bytes, mode=0o600, fsync=True)
    return private_key


def write_public_key_pem(pub: Ed25519PublicKey, pub_path: Path) -> None:
    """Write an Ed25519 public key PEM atomically to pub_path."""
    pem_bytes = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    atomic_write_bytes(pub_path, pem_bytes, mode=0o644)


def load_public_key_pem(pub_path: Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key PEM from pub_path."""
    loaded = serialization.load_pem_public_key(pub_path.read_bytes())
    if not isinstance(loaded, Ed25519PublicKey):
        raise TypeError(f"Expected Ed25519 public key at {pub_path}, got {type(loaded).__name__}")
    return loaded


def compute_record_hash(record: dict[str, Any]) -> str:
    """Compute SHA-256(RECORD_DOMAIN || canonical_json(record without hash and sig))."""
    payload = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return sha256_hex(RECORD_DOMAIN + canonical_json(payload))


def sign_record_hash(sk: Ed25519PrivateKey, record_hash: str) -> str:
    """Sign raw 32-byte record hash with Ed25519 and return standard Base64 string."""
    signature = sk.sign(bytes.fromhex(record_hash))
    return base64.b64encode(signature).decode("ascii")


def verify_record_signature(pub: Ed25519PublicKey, record_hash: str, sig_b64: str) -> bool:
    """Verify Base64 Ed25519 signature over bytes.fromhex(record_hash)."""
    try:
        digest = bytes.fromhex(record_hash)
        if len(digest) != 32:
            return False
        signature = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        pub.verify(signature, digest)
        return True
    except (InvalidSignature, ValueError, binascii.Error, UnicodeEncodeError):
        return False


def build_anchored_head(
    *,
    log_file: str,
    seq: int,
    record_count: int,
    record_hash: str,
    ts: str,
    key_id: str,
    sk: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Construct and Ed25519-sign an Anchored Head object."""
    head_body: dict[str, Any] = {
        "version": 1,
        "log_file": log_file,
        "seq": seq,
        "record_count": record_count,
        "hash": record_hash,
        "ts": ts,
        "key_id": key_id,
    }
    digest = hashlib.sha256(HEAD_DOMAIN + canonical_json(head_body)).digest()
    sig = base64.b64encode(sk.sign(digest)).decode("ascii")
    return {**head_body, "sig": sig}


def verify_head_signature(pub: Ed25519PublicKey, head: dict[str, Any]) -> bool:
    """Verify Ed25519 signature on an Anchored Head object."""
    sig_b64 = head.get("sig")
    if not isinstance(sig_b64, str) or not sig_b64:
        return False
    try:
        head_body = {k: v for k, v in head.items() if k != "sig"}
        digest = hashlib.sha256(HEAD_DOMAIN + canonical_json(head_body)).digest()
        signature = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        pub.verify(signature, digest)
        return True
    except (InvalidSignature, ValueError, binascii.Error, UnicodeEncodeError, TypeError):
        return False
