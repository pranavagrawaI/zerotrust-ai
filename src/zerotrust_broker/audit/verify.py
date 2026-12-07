"""Fail-closed verifier for ZeroTrust AI's Ed25519 hash-chained Audit Trail.

Verification check order (ADR-0005):
1. JSON syntax, 7 required audit-contract.md fields, and valid Decision enum.
2. Sequence monotonicity (0..N-1), prev_hash linkage, and SHA-256 hash recomputation.
3. Public key resolution and per-record key_id + Ed25519 signature verification.
4. Anchored Head signature, key_id, seq, record_count, and tail hash verification.

Exit codes:
- 0: Verified intact and anchored (or unanchored when allow_unanchored=True).
- 1: Tampering, schema error, or cryptographic verification failure.
- 2: Hash chain and Ed25519 signatures valid, but Anchored Head missing.
- 3: Hash chain valid, but public key missing.
- 4: CLI usage or file I/O error.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zerotrust_broker.audit.crypto import (
    GENESIS_PREV_HASH,
    compute_key_id,
    compute_record_hash,
    load_public_key_pem,
    verify_head_signature,
    verify_record_signature,
)

REQUIRED_FIELDS: tuple[str, ...] = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
VALID_DECISIONS: tuple[str, ...] = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
REQUIRED_HEAD_FIELDS: tuple[str, ...] = ("version", "log_file", "seq", "record_count", "hash", "ts", "key_id", "sig")

EXIT_OK = 0
EXIT_TAMPERED = 1
EXIT_MISSING_HEAD = 2
EXIT_MISSING_PUBKEY = 3
EXIT_IO_OR_USAGE = 4


@dataclass(frozen=True)
class VerificationResult:
    """Structured result from verify_audit_log()."""

    exit_code: int
    ok: bool
    status: str
    message: str
    record_count: int = 0
    first_bad_seq: int | None = None
    first_bad_line: int | None = None
    defect: str | None = None
    anchored: bool = False
    key_id: str | None = None
    last_seq: int | None = None
    last_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "ok": self.ok,
            "status": self.status,
            "message": self.message,
            "record_count": self.record_count,
            "first_bad_seq": self.first_bad_seq,
            "first_bad_line": self.first_bad_line,
            "defect": self.defect,
            "anchored": self.anchored,
            "key_id": self.key_id,
            "last_seq": self.last_seq,
            "last_hash": self.last_hash,
        }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def verify_audit_log(
    log_path: str | Path,
    *,
    pubkey_path: str | Path | None = None,
    head_path: str | Path | None = None,
    allow_unanchored: bool = False,
) -> VerificationResult:
    """Verify an Audit Trail JSONL file in strict ADR-0005 check order."""
    path = Path(log_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return VerificationResult(
            exit_code=EXIT_IO_OR_USAGE,
            ok=False,
            status="IO_ERROR",
            message=f"Cannot read audit log {path}: {exc}",
            defect="io_error",
        )

    # Split strictly on LF so Unicode U+2028/U+2029 inside JSON string literals never break JSONL parsing.
    indexed_lines = [
        (idx, line.rstrip("\r"))
        for idx, line in enumerate(raw_text.split("\n"), 1)
        if line.strip()
    ]
    if not indexed_lines:
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=f"Audit log {path} is empty (0 records).",
            record_count=0,
            first_bad_seq=0,
            first_bad_line=1,
            defect="empty_log",
        )

    # Step 1: Parse every non-empty line and check the 7 required audit-contract fields + valid decision.
    parsed: list[tuple[int, dict[str, Any]]] = []
    for line_no, raw_line in indexed_lines:
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=f"Invalid JSON at line {line_no}: {exc.msg}",
                record_count=len(indexed_lines),
                first_bad_line=line_no,
                defect="invalid_json",
            )
        if not isinstance(obj, dict):
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=f"Record at line {line_no} is not a JSON object.",
                record_count=len(indexed_lines),
                first_bad_line=line_no,
                defect="invalid_record_type",
            )
        seq_val = obj.get("seq")
        bad_seq = seq_val if _is_int(seq_val) else None

        missing = [f for f in REQUIRED_FIELDS if f not in obj]
        if missing:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=(
                    f"Record at line {line_no} (seq={bad_seq}) missing required fields: "
                    f"{', '.join(missing)}"
                ),
                record_count=len(indexed_lines),
                first_bad_seq=bad_seq,
                first_bad_line=line_no,
                defect="missing_required_fields",
            )

        if not _is_int(seq_val):
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=f"Record at line {line_no} has non-integer seq: {seq_val!r}",
                record_count=len(indexed_lines),
                first_bad_line=line_no,
                defect="invalid_seq_type",
            )

        decision = obj.get("decision")
        if decision not in VALID_DECISIONS:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=(
                    f"Record at line {line_no} (seq={seq_val}) has invalid decision {decision!r}; "
                    f"expected one of {', '.join(VALID_DECISIONS)}"
                ),
                record_count=len(indexed_lines),
                first_bad_seq=seq_val,
                first_bad_line=line_no,
                defect="invalid_decision",
            )

        parsed.append((line_no, obj))

    # Step 2: Sequence monotonicity, prev_hash linkage, and SHA-256 hash recomputation.
    # Runs BEFORE missing-pubkey/missing-head checks so tampered logs without sidecars exit 1.
    expected_prev_hash = GENESIS_PREV_HASH
    for expected_seq, (line_no, record) in enumerate(parsed):
        actual_seq = record["seq"]
        if actual_seq != expected_seq:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=(
                    f"Sequence mismatch at line {line_no}: expected seq={expected_seq}, "
                    f"found seq={actual_seq}"
                ),
                record_count=len(parsed),
                first_bad_seq=expected_seq,
                first_bad_line=line_no,
                defect="seq_mismatch",
            )

        prev_hash = record.get("prev_hash")
        if not isinstance(prev_hash, str) or prev_hash != expected_prev_hash:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=(
                    f"Hash chain break at seq={expected_seq} (line {line_no}): "
                    f"prev_hash mismatch"
                ),
                record_count=len(parsed),
                first_bad_seq=expected_seq,
                first_bad_line=line_no,
                defect="prev_hash_mismatch",
            )

        stored_hash = record.get("hash")
        if not isinstance(stored_hash, str) or not stored_hash:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=f"Missing or invalid hash at seq={expected_seq} (line {line_no})",
                record_count=len(parsed),
                first_bad_seq=expected_seq,
                first_bad_line=line_no,
                defect="missing_hash",
            )

        recomputed = compute_record_hash(record)
        if stored_hash != recomputed:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=(
                    f"Record hash mismatch at seq={expected_seq} (line {line_no}): "
                    f"content was modified after hashing"
                ),
                record_count=len(parsed),
                first_bad_seq=expected_seq,
                first_bad_line=line_no,
                defect="hash_mismatch",
            )

        expected_prev_hash = stored_hash

    last_line_no, last_record = parsed[-1]
    last_seq: int = last_record["seq"]
    last_hash: str = last_record["hash"]

    # Step 3: Public key resolution and per-record Ed25519 signature verification.
    resolved_pubkey = Path(pubkey_path) if pubkey_path is not None else Path(f"{path}.pub")
    if not resolved_pubkey.exists():
        return VerificationResult(
            exit_code=EXIT_MISSING_PUBKEY,
            ok=False,
            status="MISSING_PUBKEY",
            message=(
                f"SHA-256 hash chain verified across {len(parsed)} records, but public key not found at "
                f"{resolved_pubkey}. Provide an explicit key with --pubkey <path> to verify Ed25519 signatures."
            ),
            record_count=len(parsed),
            defect="missing_pubkey",
            last_seq=last_seq,
            last_hash=last_hash,
        )

    try:
        pub = load_public_key_pem(resolved_pubkey)
    except OSError as exc:
        return VerificationResult(
            exit_code=EXIT_IO_OR_USAGE,
            ok=False,
            status="IO_ERROR",
            message=f"Cannot read public key {resolved_pubkey}: {exc}",
            record_count=len(parsed),
            defect="pubkey_io_error",
            last_seq=last_seq,
            last_hash=last_hash,
        )
    except (ValueError, TypeError) as exc:
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=f"Invalid Ed25519 public key at {resolved_pubkey}: {exc}",
            record_count=len(parsed),
            defect="invalid_pubkey",
            last_seq=last_seq,
            last_hash=last_hash,
        )

    expected_key_id = compute_key_id(pub)
    for line_no, record in parsed:
        seq = record["seq"]
        rec_key_id = record.get("key_id")
        if rec_key_id != expected_key_id:
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=(
                    f"Key ID mismatch at seq={seq} (line {line_no}): "
                    f"record key_id={rec_key_id!r}, public key={expected_key_id!r}"
                ),
                record_count=len(parsed),
                first_bad_seq=seq,
                first_bad_line=line_no,
                defect="key_id_mismatch",
                key_id=expected_key_id,
            )

        sig = record.get("sig")
        if not isinstance(sig, str) or not verify_record_signature(pub, record["hash"], sig):
            return VerificationResult(
                exit_code=EXIT_TAMPERED,
                ok=False,
                status="TAMPERED",
                message=(
                    f"Ed25519 signature verification failed at seq={seq} (line {line_no}): "
                    f"forged record or re-hashed chain"
                ),
                record_count=len(parsed),
                first_bad_seq=seq,
                first_bad_line=line_no,
                defect="invalid_signature",
                key_id=expected_key_id,
            )

    # Step 4: Anchored Head verification.
    resolved_head = Path(head_path) if head_path is not None else Path(f"{path}.head")
    if not resolved_head.exists():
        if allow_unanchored:
            return VerificationResult(
                exit_code=EXIT_OK,
                ok=True,
                status="VERIFIED_UNANCHORED",
                message=(
                    f"Verified {len(parsed)} records (seq 0..{last_seq}) with key_id={expected_key_id} "
                    f"WITHOUT Anchored Head (--allow-unanchored; tail truncation not ruled out)."
                ),
                record_count=len(parsed),
                anchored=False,
                key_id=expected_key_id,
                last_seq=last_seq,
                last_hash=last_hash,
            )
        return VerificationResult(
            exit_code=EXIT_MISSING_HEAD,
            ok=False,
            status="MISSING_HEAD",
            message=(
                f"Hash chain and Ed25519 signatures verified across {len(parsed)} records, but Anchored Head "
                f"not found at {resolved_head} (tail truncation cannot be ruled out). "
                f"Pass --head <path> or --allow-unanchored to verify without an anchor."
            ),
            record_count=len(parsed),
            defect="missing_head",
            anchored=False,
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    try:
        head_raw = resolved_head.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return VerificationResult(
            exit_code=EXIT_IO_OR_USAGE,
            ok=False,
            status="IO_ERROR",
            message=f"Cannot read Anchored Head {resolved_head}: {exc}",
            record_count=len(parsed),
            defect="head_io_error",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    try:
        head = json.loads(head_raw)
    except json.JSONDecodeError as exc:
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=f"Anchored Head {resolved_head} is not valid JSON: {exc.msg}",
            record_count=len(parsed),
            first_bad_seq=last_seq,
            first_bad_line=last_line_no,
            defect="invalid_head_json",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    if not isinstance(head, dict) or any(f not in head for f in REQUIRED_HEAD_FIELDS):
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=f"Anchored Head {resolved_head} missing required fields.",
            record_count=len(parsed),
            first_bad_seq=last_seq,
            first_bad_line=last_line_no,
            defect="invalid_head_schema",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    if head.get("version") != 1 or not _is_int(head.get("seq")) or not _is_int(head.get("record_count")):
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=f"Anchored Head {resolved_head} has invalid version, seq, or record_count.",
            record_count=len(parsed),
            first_bad_seq=last_seq,
            first_bad_line=last_line_no,
            defect="invalid_head_schema",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    if head.get("key_id") != expected_key_id:
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=(
                f"Anchored Head key_id mismatch: head key_id={head.get('key_id')!r}, "
                f"expected {expected_key_id!r}"
            ),
            record_count=len(parsed),
            first_bad_seq=last_seq,
            first_bad_line=last_line_no,
            defect="head_key_id_mismatch",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    if not verify_head_signature(pub, head):
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=f"Anchored Head Ed25519 signature invalid in {resolved_head}",
            record_count=len(parsed),
            first_bad_seq=last_seq,
            first_bad_line=last_line_no,
            defect="invalid_head_signature",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    head_seq: int = head["seq"]
    head_count: int = head["record_count"]
    head_hash: Any = head["hash"]

    if len(parsed) < head_count or last_seq < head_seq:
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=(
                f"Tail truncation detected at seq={last_seq + 1} (line {len(parsed) + 1}): "
                f"Anchored Head commits to {head_count} records (seq 0..{head_seq}), "
                f"but log ends at seq={last_seq} ({len(parsed)} records)"
            ),
            record_count=len(parsed),
            first_bad_seq=last_seq + 1,
            first_bad_line=len(parsed) + 1,
            defect="truncated",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    if head_seq != last_seq or head_count != len(parsed) or head_hash != last_hash:
        return VerificationResult(
            exit_code=EXIT_TAMPERED,
            ok=False,
            status="TAMPERED",
            message=(
                f"Anchored Head mismatch at seq={last_seq} (line {last_line_no}): "
                f"head commits to seq={head_seq}, count={head_count}, hash={head_hash}; "
                f"log tail is seq={last_seq}, count={len(parsed)}, hash={last_hash}"
            ),
            record_count=len(parsed),
            first_bad_seq=last_seq,
            first_bad_line=last_line_no,
            defect="head_mismatch",
            key_id=expected_key_id,
            last_seq=last_seq,
            last_hash=last_hash,
        )

    return VerificationResult(
        exit_code=EXIT_OK,
        ok=True,
        status="VERIFIED",
        message=(
            f"Verified {len(parsed)} records (seq 0..{last_seq}), Ed25519 signatures, "
            f"and Anchored Head (key_id={expected_key_id})."
        ),
        record_count=len(parsed),
        anchored=True,
        key_id=expected_key_id,
        last_seq=last_seq,
        last_hash=last_hash,
    )
