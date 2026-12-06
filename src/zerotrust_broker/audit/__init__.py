"""Tamper-evident Ed25519 Audit Trail, Anchored Head, Scrubbing, OCSF Exporter, and CLI."""

from zerotrust_broker.audit.crypto import (
    DEFAULT_KEY_PATH,
    GENESIS_PREV_HASH,
    HEAD_DOMAIN,
    RECORD_DOMAIN,
    canonical_json,
    compute_key_id,
    compute_record_hash,
)
from zerotrust_broker.audit.ocsf import export_ocsf, record_to_ocsf
from zerotrust_broker.audit.scrub import (
    compute_args_sha256,
    compute_output_sha256,
    scrub_args,
)
from zerotrust_broker.audit.sink import SignedAnchoredJsonlSink
from zerotrust_broker.audit.verify import (
    EXIT_IO_OR_USAGE,
    EXIT_MISSING_HEAD,
    EXIT_MISSING_PUBKEY,
    EXIT_OK,
    EXIT_TAMPERED,
    VerificationResult,
    verify_audit_log,
)
from zerotrust_broker.audit.view import format_detailed, format_table, load_filtered_records, render_view

__all__ = [
    "DEFAULT_KEY_PATH",
    "EXIT_IO_OR_USAGE",
    "EXIT_MISSING_HEAD",
    "EXIT_MISSING_PUBKEY",
    "EXIT_OK",
    "EXIT_TAMPERED",
    "GENESIS_PREV_HASH",
    "HEAD_DOMAIN",
    "RECORD_DOMAIN",
    "SignedAnchoredJsonlSink",
    "VerificationResult",
    "canonical_json",
    "compute_args_sha256",
    "compute_key_id",
    "compute_output_sha256",
    "compute_record_hash",
    "export_ocsf",
    "format_detailed",
    "format_table",
    "load_filtered_records",
    "record_to_ocsf",
    "render_view",
    "scrub_args",
    "verify_audit_log",
]
