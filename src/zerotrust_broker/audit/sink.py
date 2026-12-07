"""Append-only, Ed25519-signed, Anchored-Head Audit Trail sink.

Implements the AuditSink Protocol from zerotrust_broker.core.types with:
- SHA-256 hash chaining + per-record Ed25519 signatures
- Atomic <log>.head (and optional ZEROTRUST_ANCHOR_PATH mirror) updates
- Strict ADR-0004 argument scrubbing and raw-output exclusion
- Startup resume under matching key_id or timestamped rotation on key change
- Fail-closed health tracking on any write I/O error
"""

from __future__ import annotations

import json
import os
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self, TextIO

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from zerotrust_broker.audit.crypto import (
    DEFAULT_KEY_PATH,
    GENESIS_PREV_HASH,
    atomic_write_bytes,
    build_anchored_head,
    canonical_json,
    compute_key_id,
    compute_record_hash,
    load_or_create_private_key,
    sign_record_hash,
    utc_now_iso,
    verify_head_signature,
    verify_record_signature,
    write_public_key_pem,
)
from zerotrust_broker.audit.scrub import (
    compute_args_sha256,
    compute_output_sha256,
    scrub_args,
)
from zerotrust_broker.core.types import AuditEvent


class SignedAnchoredJsonlSink:
    """Thread-safe append-only JSONL AuditSink with per-record Ed25519 signatures and Anchored Head."""

    def __init__(
        self,
        path: str | Path,
        key_path: str | Path = DEFAULT_KEY_PATH,
        anchor_path: str | Path | None = None,
        fsync_per_record: bool = False,
    ) -> None:
        self._lock = threading.Lock()
        self._path = Path(path)
        self._head_path = Path(f"{self._path}.head")
        self._pub_path = Path(f"{self._path}.pub")
        self._fsync_per_record = fsync_per_record
        self._healthy = True
        self._file: TextIO | None = None
        self._seq = 0
        self._prev_hash = GENESIS_PREV_HASH

        env_anchor = os.environ.get("ZEROTRUST_ANCHOR_PATH", "").strip()
        clean_anchor = str(anchor_path).strip() if anchor_path is not None else ""
        resolved_anchor = clean_anchor or env_anchor
        self._anchor_path: Path | None = Path(resolved_anchor) if resolved_anchor else None

        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._key_path, self._private_key = self._resolve_and_load_key(Path(key_path))
        self._public_key: Ed25519PublicKey = self._private_key.public_key()
        self._key_id: str = compute_key_id(self._public_key)

        self._initialize_chain()
        write_public_key_pem(self._public_key, self._pub_path)
        self._file = self._path.open("a", encoding="utf-8")

    def _resolve_and_load_key(self, requested_key_path: Path) -> tuple[Path, Ed25519PrivateKey]:
        env_key = os.environ.get("ZEROTRUST_AUDIT_KEY_PATH", "").strip()
        using_default_location = requested_key_path == DEFAULT_KEY_PATH and not env_key
        effective_path = Path(env_key) if (requested_key_path == DEFAULT_KEY_PATH and env_key) else requested_key_path

        try:
            return effective_path, load_or_create_private_key(effective_path)
        except PermissionError:
            if not using_default_location:
                raise
            fallback = self._path.parent / ".keys" / "audit_signing.key"
            print(
                f"WARNING: Cannot access default audit signing key at {effective_path}; "
                f"falling back to {fallback} (set ZEROTRUST_AUDIT_KEY_PATH to override).",
                file=sys.stderr,
            )
            return fallback, load_or_create_private_key(fallback)

    def _rotate_existing_files(self) -> Path:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        stem = self._path.stem
        suffix = self._path.suffix
        rotated_log = self._path.with_name(f"{stem}.{stamp}{suffix}")
        counter = 1
        while rotated_log.exists():
            rotated_log = self._path.with_name(f"{stem}.{stamp}-{counter}{suffix}")
            counter += 1

        pairs = (
            (self._path, rotated_log),
            (self._head_path, Path(f"{rotated_log}.head")),
            (self._pub_path, Path(f"{rotated_log}.pub")),
        )
        for src, dst in pairs:
            if src.exists():
                os.replace(src, dst)
        return rotated_log

    def _initialize_chain(self) -> None:
        if not self._path.exists():
            self._seq = 0
            self._prev_hash = GENESIS_PREV_HASH
            return

        raw_text = self._path.read_text(encoding="utf-8")
        # Split strictly on LF so Unicode U+2028/U+2029 inside JSON string literals never split a JSONL record.
        non_empty_lines = [line.rstrip("\r") for line in raw_text.split("\n") if line.strip()]
        if not non_empty_lines:
            self._seq = 0
            self._prev_hash = GENESIS_PREV_HASH
            return

        try:
            last_record = json.loads(non_empty_lines[-1])
        except json.JSONDecodeError:
            self._rotate_existing_files()
            self._seq = 0
            self._prev_hash = GENESIS_PREV_HASH
            return

        if not isinstance(last_record, dict) or last_record.get("key_id") != self._key_id:
            self._rotate_existing_files()
            self._seq = 0
            self._prev_hash = GENESIS_PREV_HASH
            return

        # Existing log matches active key_id: verify tail and head before resuming.
        last_seq = last_record.get("seq")
        last_hash = last_record.get("hash")
        last_sig = last_record.get("sig")
        if (
            not isinstance(last_seq, int)
            or isinstance(last_seq, bool)
            or last_seq != len(non_empty_lines) - 1
            or not isinstance(last_hash, str)
            or not isinstance(last_sig, str)
        ):
            raise ValueError(
                f"Cannot resume audit log {self._path}: malformed tail record under active key_id {self._key_id}"
            )

        if compute_record_hash(last_record) != last_hash:
            raise ValueError(
                f"Cannot resume audit log {self._path}: tail hash mismatch at seq {last_seq}"
            )

        if not verify_record_signature(self._public_key, last_hash, last_sig):
            raise ValueError(
                f"Cannot resume audit log {self._path}: tail Ed25519 signature invalid at seq {last_seq}"
            )

        heads_to_check: list[Path] = [self._head_path]
        if self._anchor_path is not None and self._anchor_path != self._head_path:
            heads_to_check.append(self._anchor_path)

        for head_file in heads_to_check:
            if not head_file.exists():
                continue
            try:
                head = json.loads(head_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Cannot resume audit log {self._path}: corrupt head file {head_file}") from exc
            if (
                not isinstance(head, dict)
                or head.get("key_id") != self._key_id
                or head.get("seq") != last_seq
                or head.get("record_count") != len(non_empty_lines)
                or head.get("hash") != last_hash
                or not verify_head_signature(self._public_key, head)
            ):
                raise ValueError(
                    f"Cannot resume audit log {self._path}: anchored head {head_file} does not match tail"
                )

        self._seq = last_seq + 1
        self._prev_hash = last_hash

    @property
    def healthy(self) -> bool:
        return self._healthy

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def log_path(self) -> Path:
        return self._path

    @property
    def head_path(self) -> Path:
        return self._head_path

    @property
    def pub_path(self) -> Path:
        return self._pub_path

    @property
    def key_path(self) -> Path:
        return self._key_path

    @property
    def next_seq(self) -> int:
        return self._seq

    def _build_record(self, event: AuditEvent) -> dict[str, Any]:
        ts = event.ts or utc_now_iso()
        record: dict[str, Any] = {
            "seq": self._seq,
            "ts": ts,
            "run_id": event.run_id,
            "agent": event.agent,
            "tool": event.tool,
            "decision": event.decision,
            "reason": event.reason,
            "event_type": event.event_type,
            "args": scrub_args(event.args),
            "args_sha256": compute_args_sha256(event.args),
            "output_sha256": compute_output_sha256(event.raw_output),
            "resource": event.resource,
            "action": event.action,
            "classification": event.classification,
            "signals": list(event.signals),
            "policy_ids": list(event.policy_ids),
            "threat_refs": event.threat_refs.to_dict(),
            "trust_score": event.trust_score,
            "risk_score": event.risk_score,
            "remediation": event.remediation,
            "approved": event.approved,
            "executed": event.executed,
            "monitored": event.monitored,
            "sanitized": event.sanitized,
            "partial_coverage": event.partial_coverage,
            "inspection_failed": event.inspection_failed,
            "source_record": event.source_record,
            "source_field": event.source_field,
            "policy_hash": event.policy_hash,
            "config_hash": event.config_hash,
            "key_id": self._key_id,
            "prev_hash": self._prev_hash,
        }
        if event.tainted_resources:
            record["tainted_resources"] = [[res, cls] for res, cls in event.tainted_resources]
        if event.claimed_agent is not None:
            record["claimed_agent"] = event.claimed_agent
        if event.latency_ms is not None:
            record["latency_ms"] = event.latency_ms

        record_hash = compute_record_hash(record)
        record["hash"] = record_hash
        record["sig"] = sign_record_hash(self._private_key, record_hash)
        return record

    def write(self, event: AuditEvent) -> dict[str, Any]:
        """Append one signed record to the Audit Trail and atomically advance the Anchored Head."""
        with self._lock:
            if not self._healthy or self._file is None or self._file.closed:
                self._healthy = False
                raise OSError("Audit sink is not healthy or already closed")

            record = self._build_record(event)
            line = canonical_json(record).decode("utf-8") + "\n"
            head = build_anchored_head(
                log_file=self._path.name,
                seq=self._seq,
                record_count=self._seq + 1,
                record_hash=record["hash"],
                ts=record["ts"],
                key_id=self._key_id,
                sk=self._private_key,
            )
            head_bytes = canonical_json(head) + b"\n"

            try:
                self._file.write(line)
                self._file.flush()
                if self._fsync_per_record:
                    os.fsync(self._file.fileno())
                atomic_write_bytes(self._head_path, head_bytes, mode=0o644, fsync=self._fsync_per_record)
                if self._anchor_path is not None:
                    atomic_write_bytes(self._anchor_path, head_bytes, mode=0o644, fsync=self._fsync_per_record)
            except OSError as exc:
                self._healthy = False
                print(f"ERROR: ZeroTrust audit sink write failure: {exc}", file=sys.stderr)
                raise

            self._seq += 1
            self._prev_hash = record["hash"]
            return record

    def close(self) -> None:
        """Flush, fsync, and close the underlying Audit Trail file."""
        with self._lock:
            if self._file is not None and not self._file.closed:
                try:
                    self._file.flush()
                    if hasattr(self._file, "fileno"):
                        os.fsync(self._file.fileno())
                except (OSError, ValueError):
                    pass
                finally:
                    self._file.close()
                    self._file = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
