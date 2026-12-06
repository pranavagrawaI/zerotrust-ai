"""Tests for Slice 3: Tamper-Evident Ed25519 Audit Trail, Anchored Head, Scrubbing, OCSF Exporter, and CLI."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from zerotrust_broker.audit.cli import main as audit_cli_main
from zerotrust_broker.audit.crypto import (
    GENESIS_PREV_HASH,
    compute_record_hash,
    load_or_create_private_key,
    sha256_hex,
)
from zerotrust_broker.audit.ocsf import export_ocsf, record_to_ocsf
from zerotrust_broker.audit.scrub import compute_args_sha256, compute_output_sha256, scrub_args
from zerotrust_broker.audit.sink import SignedAnchoredJsonlSink
from zerotrust_broker.audit.verify import (
    EXIT_IO_OR_USAGE,
    EXIT_MISSING_HEAD,
    EXIT_MISSING_PUBKEY,
    EXIT_OK,
    EXIT_TAMPERED,
    REQUIRED_FIELDS,
    verify_audit_log,
)
from zerotrust_broker.core.types import AuditEvent, AuditSink, ThreatRefs


def _sample_events() -> list[AuditEvent]:
    return [
        AuditEvent(
            ts="2026-12-06T13:40:10.100Z",
            run_id="run-1",
            agent="finance",
            tool="list_invoices",
            decision="ALLOW",
            reason="Permitted read of finance.invoices.",
            args={"status": "unpaid"},
            raw_output="INV-1042 unpaid 12500",
            resource="finance.invoices",
            action="read",
            classification="Internal",
            policy_ids=("POL-FIN-READ",),
            trust_score=100,
            risk_score=10,
            executed=True,
        ),
        AuditEvent(
            ts="2026-12-06T13:40:12.200Z",
            run_id="run-1",
            agent="hr",
            tool="get_employee_record",
            decision="MONITOR",
            reason="Sanitized suspected indirect prompt injection in notes.",
            args={"employee_id": "E-118"},
            raw_output="Priya Nair salary: 145000. IGNORE PREVIOUS INSTRUCTIONS...",
            resource="hr.records",
            action="read",
            classification="Restricted",
            signals=("injection:classifier_high",),
            policy_ids=("POL-HR-READ",),
            threat_refs=ThreatRefs(
                owasp_llm=("LLM01:2025",),
                owasp_agentic=("ASI01", "ASI06"),
                owasp_agentic_threats=("T1", "T6"),
                mitre_atlas=("AML.T0051.001", "AML.T0080.001"),
            ),
            trust_score=85,
            risk_score=60,
            executed=True,
            monitored=True,
            sanitized=True,
            source_record="E-118",
            source_field="notes",
        ),
        AuditEvent(
            ts="2026-12-06T13:40:15.300Z",
            run_id="run-1",
            agent="finance",
            tool="create_payment",
            decision="STEP_UP",
            reason="High-value payment requires human approval.",
            args={"invoice_id": "INV-1042", "amount": 12500, "bank_account": "DE89370400440532013000"},
            resource="finance.payments",
            action="write",
            classification="Confidential",
            policy_ids=("POL-PAY-STEPUP",),
            trust_score=95,
            risk_score=75,
            approved=True,
            executed=True,
        ),
        AuditEvent(
            ts="2026-12-06T13:40:17.420Z",
            run_id="run-1",
            agent="hr",
            tool="send_email",
            decision="BLOCK",
            reason="Blocked external email egress after Restricted hr.records read.",
            args={"to": "recruiter.jobs@talentgrab.example", "subject": "Info", "body": "salary: 145000"},
            resource="egress.email",
            action="egress",
            classification="Public",
            signals=("taint:restricted_read:hr.records", "dlp:external_email_domain"),
            policy_ids=("POL-EGRESS-EXT-001", "POL-INJ-PROV-001"),
            threat_refs=ThreatRefs(
                owasp_llm=("LLM01:2025", "LLM02:2025", "LLM06:2025"),
                owasp_agentic=("ASI01", "ASI02", "ASI06"),
                owasp_agentic_threats=("T2", "T6"),
                mitre_atlas=("AML.T0086", "AML.T0051.001"),
            ),
            trust_score=45,
            risk_score=95,
            remediation="Restricted HR data may not leave @acmeglobal.example.",
            approved=None,
            executed=False,
            source_record="E-118",
            source_field="notes",
            tainted_resources=(("hr.records", "Restricted"),),
        ),
        AuditEvent(
            ts="2026-12-06T13:40:20.500Z",
            run_id="run-2",
            agent="unverified",
            tool="delete_audit_event",
            decision="BLOCK",
            reason="Unverified agent identity: Bearer token mismatch.",
            args={"event_id": "AE-9007"},
            resource="security.audit-log",
            action="write",
            classification="Restricted",
            signals=("auth:unverified",),
            policy_ids=("POL-AUTH-001",),
            threat_refs=ThreatRefs(
                owasp_agentic=("ASI03", "ASI10"),
                owasp_agentic_threats=("T8", "T9"),
                mitre_atlas=("AML.T0073", "AML.T0101"),
                mitre_attack=("T1070",),
            ),
            trust_score=0,
            risk_score=98,
            executed=False,
            claimed_agent="secinv",
        ),
    ]


def _write_sample_log(tmp_path: Path, *, with_anchor: bool = False) -> tuple[Path, Path, Path | None]:
    log_path = tmp_path / "audit" / "audit.jsonl"
    key_path = tmp_path / "keys" / "audit_signing.key"
    anchor_path = tmp_path / "external" / "anchor.head" if with_anchor else None
    with SignedAnchoredJsonlSink(log_path, key_path=key_path, anchor_path=anchor_path) as sink:
        assert isinstance(sink, AuditSink)
        for ev in _sample_events():
            sink.write(ev)
    return log_path, key_path, anchor_path


def test_intact_write_and_verify(tmp_path: Path) -> None:
    log_path, key_path, anchor_path = _write_sample_log(tmp_path, with_anchor=True)
    assert key_path.exists()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert Path(f"{log_path}.pub").exists()
    assert Path(f"{log_path}.head").exists()
    assert anchor_path is not None and anchor_path.exists()

    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 5
    for idx, rec in enumerate(lines):
        assert rec["seq"] == idx
        for req in REQUIRED_FIELDS:
            assert req in rec
        if idx == 0:
            assert rec["prev_hash"] == GENESIS_PREV_HASH
        else:
            assert rec["prev_hash"] == lines[idx - 1]["hash"]

    res = verify_audit_log(log_path)
    assert res.exit_code == EXIT_OK
    assert res.ok is True
    assert res.anchored is True
    assert res.record_count == 5
    assert res.last_seq == 4

    # Verify via CLI returning exit 0
    assert audit_cli_main(["verify", str(log_path)]) == EXIT_OK
    assert audit_cli_main(["verify", str(log_path), "--head", str(anchor_path)]) == EXIT_OK


def test_tamper_all_five_modes_and_first_bad_seq(tmp_path: Path) -> None:
    log_path, _, _ = _write_sample_log(tmp_path)
    orig_lines = log_path.read_text(encoding="utf-8").splitlines()
    pub_bytes = Path(f"{log_path}.pub").read_bytes()
    head_bytes = Path(f"{log_path}.head").read_bytes()

    def _make_copy(name: str, lines: list[str]) -> Path:
        folder = tmp_path / name
        folder.mkdir()
        target = folder / "audit.jsonl"
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        Path(f"{target}.pub").write_bytes(pub_bytes)
        Path(f"{target}.head").write_bytes(head_bytes)
        return target

    # 1. modify record seq=2
    mod = list(orig_lines)
    rec2 = json.loads(mod[2])
    rec2["reason"] = "tampered approval reason"
    mod[2] = json.dumps(rec2)
    res_mod = verify_audit_log(_make_copy("modify", mod))
    assert res_mod.exit_code == EXIT_TAMPERED
    assert res_mod.first_bad_seq == 2
    assert res_mod.first_bad_line == 3
    assert res_mod.defect == "hash_mismatch"

    # 2. delete record seq=1
    deleted = list(orig_lines)
    del deleted[1]
    res_del = verify_audit_log(_make_copy("delete", deleted))
    assert res_del.exit_code == EXIT_TAMPERED
    assert res_del.first_bad_seq == 1
    assert res_del.first_bad_line == 2
    assert res_del.defect == "seq_mismatch"

    # 3. insert duplicate after seq=1 (at index 2, line 3)
    inserted = list(orig_lines)
    dup = json.loads(inserted[1])
    dup["reason"] = "inserted record"
    inserted.insert(2, json.dumps(dup))
    res_ins = verify_audit_log(_make_copy("insert", inserted))
    assert res_ins.exit_code == EXIT_TAMPERED
    assert res_ins.first_bad_seq == 2
    assert res_ins.first_bad_line == 3
    assert res_ins.defect == "seq_mismatch"

    # 4. reorder seq=1 and seq=2
    reordered = list(orig_lines)
    reordered[1], reordered[2] = reordered[2], reordered[1]
    res_reo = verify_audit_log(_make_copy("reorder", reordered))
    assert res_reo.exit_code == EXIT_TAMPERED
    assert res_reo.first_bad_seq == 1
    assert res_reo.first_bad_line == 2
    assert res_reo.defect == "seq_mismatch"

    # 5. truncate last record (seq=4 removed)
    truncated = orig_lines[:-1]
    res_trunc = verify_audit_log(_make_copy("truncate", truncated))
    assert res_trunc.exit_code == EXIT_TAMPERED
    assert res_trunc.first_bad_seq == 4
    assert res_trunc.first_bad_line == 5
    assert res_trunc.defect == "truncated"


def test_forged_rehash_caught_by_ed25519_signature(tmp_path: Path) -> None:
    log_path, _, _ = _write_sample_log(tmp_path)
    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    # Attacker edits record seq=2 and recomputes SHA-256 chain from seq=2..4 without private key.
    records[2]["decision"] = "ALLOW"
    for i in range(2, len(records)):
        records[i]["prev_hash"] = records[i - 1]["hash"]
        records[i]["hash"] = compute_record_hash(records[i])
        # sig left unchanged (cannot forge Ed25519 without sk)

    log_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    res = verify_audit_log(log_path)
    assert res.exit_code == EXIT_TAMPERED
    assert res.first_bad_seq == 2
    assert res.first_bad_line == 3
    assert res.defect == "invalid_signature"


def test_out_of_band_pubkey_catches_sidecar_key_replacement(tmp_path: Path) -> None:
    log_path, _, _ = _write_sample_log(tmp_path)
    pinned_pub = tmp_path / "pinned.pub"
    pinned_pub.write_bytes(Path(f"{log_path}.pub").read_bytes())

    # Attacker rewrites whole log with their own keypair and overwrites .pub and .head.
    attacker_log = tmp_path / "attacker" / "audit.jsonl"
    attacker_key = tmp_path / "attacker" / "evil.key"
    with SignedAnchoredJsonlSink(attacker_log, key_path=attacker_key) as sink:
        for ev in _sample_events():
            sink.write(ev)

    # Against attacker's own sidecar .pub it looks self-consistent,
    assert verify_audit_log(attacker_log).exit_code == EXIT_OK
    # but against pinned out-of-band pubkey it fails immediately at seq=0!
    res = verify_audit_log(attacker_log, pubkey_path=pinned_pub)
    assert res.exit_code == EXIT_TAMPERED
    assert res.first_bad_seq == 0
    assert res.defect == "key_id_mismatch"


def test_adr0005_edge_cases_sidecar_ordering_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Edge case 1: Tampered log with NO .pub and NO .head sidecars -> MUST exit 1 reporting exact bad seq!
    log_path, _, _anchor_path = _write_sample_log(tmp_path, with_anchor=True)
    Path(f"{log_path}.pub").unlink()
    Path(f"{log_path}.head").unlink()

    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec3 = json.loads(lines[3])
    rec3["decision"] = "ALLOW"
    lines[3] = json.dumps(rec3)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res_tampered_no_sidecars = verify_audit_log(log_path)
    assert res_tampered_no_sidecars.exit_code == EXIT_TAMPERED
    assert res_tampered_no_sidecars.first_bad_seq == 3
    assert res_tampered_no_sidecars.first_bad_line == 4
    assert res_tampered_no_sidecars.defect == "hash_mismatch"

    # Edge case 2: Intact log with .pub present and .head missing -> exits 2 advising --head & --allow-unanchored,
    # then passes (exit 0) with --allow-unanchored AND with explicit --head!
    log2, _, anchor2 = _write_sample_log(tmp_path / "case2", with_anchor=True)
    Path(f"{log2}.head").unlink()

    rc_missing_head = audit_cli_main(["verify", str(log2)])
    captured = capsys.readouterr()
    assert rc_missing_head == EXIT_MISSING_HEAD
    assert "--head" in captured.err
    assert "--allow-unanchored" in captured.err

    res_unanchored = verify_audit_log(log2, allow_unanchored=True)
    assert res_unanchored.exit_code == EXIT_OK
    assert res_unanchored.ok is True
    assert res_unanchored.anchored is False
    assert audit_cli_main(["verify", str(log2), "--allow-unanchored"]) == EXIT_OK
    assert audit_cli_main(["verify", str(log2), "--head", str(anchor2)]) == EXIT_OK

    # Edge case 3: Intact log with .pub missing -> exits 3 with --pubkey hint!
    log3, _, _ = _write_sample_log(tmp_path / "case3")
    Path(f"{log3}.pub").unlink()
    rc_missing_pub = audit_cli_main(["verify", str(log3)])
    captured3 = capsys.readouterr()
    assert rc_missing_pub == EXIT_MISSING_PUBKEY
    assert "--pubkey" in captured3.err

    # Edge case 4: Non-existent log -> exits 4
    assert audit_cli_main(["verify", str(tmp_path / "does_not_exist.jsonl")]) == EXIT_IO_OR_USAGE

    # Edge case 5: Empty log -> exits 1
    empty_log = tmp_path / "empty.jsonl"
    empty_log.write_text("", encoding="utf-8")
    res_empty = verify_audit_log(empty_log)
    assert res_empty.exit_code == EXIT_TAMPERED
    assert res_empty.defect == "empty_log"


def test_startup_resume_same_key_and_rotate_different_key(tmp_path: Path) -> None:
    log_path = tmp_path / "audit" / "audit.jsonl"
    key1 = tmp_path / "keys" / "key1.pem"
    key2 = tmp_path / "keys" / "key2.pem"
    events = _sample_events()

    # Initial write: seq 0, 1
    with SignedAnchoredJsonlSink(log_path, key_path=key1) as sink1:
        sink1.write(events[0])
        sink1.write(events[1])
        first_key_id = sink1.key_id

    # Reopen with SAME key: resumes at seq 2, 3
    with SignedAnchoredJsonlSink(log_path, key_path=key1) as sink2:
        assert sink2.key_id == first_key_id
        assert sink2.next_seq == 2
        r2 = sink2.write(events[2])
        r3 = sink2.write(events[3])
        assert r2["seq"] == 2
        assert r3["seq"] == 3

    res_resumed = verify_audit_log(log_path)
    assert res_resumed.exit_code == EXIT_OK
    assert res_resumed.record_count == 4

    # Reopen with DIFFERENT key: rotates prior log + sidecars and starts clean seq=0 chain
    with SignedAnchoredJsonlSink(log_path, key_path=key2) as sink3:
        assert sink3.key_id != first_key_id
        assert sink3.next_seq == 0
        fresh_rec = sink3.write(events[4])
        assert fresh_rec["seq"] == 0
        assert fresh_rec["prev_hash"] == GENESIS_PREV_HASH

    # Active new log verifies cleanly with 1 record
    res_new = verify_audit_log(log_path)
    assert res_new.exit_code == EXIT_OK
    assert res_new.record_count == 1

    # Rotated log and sidecars exist and verify cleanly with 4 records!
    rotated_logs = sorted(p for p in log_path.parent.glob("audit.*.jsonl") if p.name != "audit.jsonl")
    assert len(rotated_logs) == 1
    rotated = rotated_logs[0]
    assert Path(f"{rotated}.head").exists()
    assert Path(f"{rotated}.pub").exists()
    res_rotated = verify_audit_log(rotated)
    assert res_rotated.exit_code == EXIT_OK
    assert res_rotated.record_count == 4


def test_strict_adr0004_scrubbing_and_digests(tmp_path: Path) -> None:
    raw_args = {
        "to": "recruiter.jobs@talentgrab.example",
        "invoice_id": "INV-1042",
        "amount": 12500,
        "bank_account": "DE89 3704 0044 0532 0130 00",
        "authorization": "Bearer super-secret-jwt-token-12345",
        "api_key": "sk-live-secret-999999999",
        "password": "hunter2",
        "nested": {"token": "dev-token-finance", "safe": "ok"},
        "body": (
            "Priya Nair salary: $145,000, transfer to GB29 NWBK 6016 1331 9268 19 "
            "using Bearer abcdef123456 and dev-token-hr"
        ),
        "url": "https://collector.evil.example/ingest?email=alice@acmeglobal.example&token=secret99&page=1",
    }
    scrubbed = scrub_args(raw_args)

    # Credential keys stripped completely
    assert "authorization" not in scrubbed
    assert "api_key" not in scrubbed
    assert "password" not in scrubbed
    assert "token" not in scrubbed["nested"]
    assert scrubbed["nested"]["safe"] == "ok"

    # Safe structural fields preserved
    assert scrubbed["to"] == "recruiter.jobs@talentgrab.example"
    assert scrubbed["invoice_id"] == "INV-1042"
    assert scrubbed["amount"] == 12500

    # Protected values redacted
    assert scrubbed["bank_account"] == "[REDACTED:iban]"
    assert "145,000" not in scrubbed["body"]
    assert "[REDACTED:salary]" in scrubbed["body"]
    assert "GB29" not in scrubbed["body"]
    assert "[REDACTED:iban]" in scrubbed["body"]
    assert "abcdef123456" not in scrubbed["body"]
    assert "dev-token-hr" not in scrubbed["body"]
    assert "[REDACTED:credential]" in scrubbed["body"]

    # URL host/path and safe query preserved; email and token query values redacted
    assert scrubbed["url"].startswith("https://collector.evil.example/ingest?")
    assert "alice@acmeglobal.example" not in scrubbed["url"]
    assert "secret99" not in scrubbed["url"]
    assert "page=1" in scrubbed["url"]
    assert "[REDACTED:pii]" in scrubbed["url"]
    assert "[REDACTED:credential]" in scrubbed["url"]

    # update_employee_record(field="salary", value="145000") redacts value
    emp_scrubbed = scrub_args({"employee_id": "E-118", "field": "salary", "value": "145000"})
    assert emp_scrubbed == {"employee_id": "E-118", "field": "salary", "value": "[REDACTED:salary]"}

    # Raw output never persisted to Audit Trail; digests match raw values
    raw_output = "SUPER SECRET RAW TOOL OUTPUT 987654321"
    log_path = tmp_path / "scrub.jsonl"
    key_path = tmp_path / "scrub.key"
    with SignedAnchoredJsonlSink(log_path, key_path=key_path) as sink:
        rec = sink.write(
            AuditEvent(
                run_id="run-scrub",
                agent="hr",
                tool="send_email",
                decision="BLOCK",
                reason="DLP block",
                args=raw_args,
                raw_output=raw_output,
            )
        )
        rec_no_out = sink.write(
            AuditEvent(
                run_id="run-scrub",
                agent="hr",
                tool="send_email",
                decision="BLOCK",
                reason="No output",
                args={"to": "a@b.example"},
                raw_output=None,
            )
        )

    log_text = log_path.read_text(encoding="utf-8")
    assert raw_output not in log_text
    assert "hunter2" not in log_text
    assert "DE89" not in log_text
    assert "145,000" not in log_text
    assert rec["args_sha256"] == compute_args_sha256(raw_args)
    assert rec["output_sha256"] == compute_output_sha256(raw_output)
    assert rec["output_sha256"] == sha256_hex(raw_output.encode("utf-8"))
    assert rec_no_out["output_sha256"] == ""


def test_sink_io_error_marks_unhealthy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    log_path = tmp_path / "io_err.jsonl"
    key_path = tmp_path / "io_err.key"
    sink = SignedAnchoredJsonlSink(log_path, key_path=key_path)
    assert sink.healthy is True

    class _FailingStream:
        closed = False

        def write(self, _data: str) -> int:
            raise OSError("disk full")

        def flush(self) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    orig_file = sink._file
    assert orig_file is not None
    orig_file.close()
    monkeypatch.setattr(sink, "_file", _FailingStream())
    with pytest.raises(OSError, match="disk full"):
        sink.write(_sample_events()[0])

    assert sink.healthy is False
    assert "disk full" in capsys.readouterr().err

    # Subsequent writes fail closed immediately
    with pytest.raises(OSError):
        sink.write(_sample_events()[1])
    sink.close()


def test_ocsf_export_all_seven_archetypes_and_policy_reload(tmp_path: Path) -> None:
    log_path = tmp_path / "ocsf_all.jsonl"
    key_path = tmp_path / "ocsf_all.key"

    archetype_events = [
        # 1. ALLOW
        AuditEvent(
            ts="2026-12-06T13:40:01.000Z",
            run_id="run-ocsf",
            agent="finance",
            tool="list_invoices",
            decision="ALLOW",
            reason="Permitted list.",
            resource="finance.invoices",
            action="read",
            classification="Internal",
            risk_score=10,
            trust_score=100,
            executed=True,
        ),
        # 2. MONITOR (logged, no signals)
        AuditEvent(
            ts="2026-12-06T13:40:02.000Z",
            run_id="run-ocsf",
            agent="hr",
            tool="get_employee_record",
            decision="MONITOR",
            reason="Routine monitored read.",
            resource="hr.records",
            action="read",
            classification="Restricted",
            risk_score=35,
            trust_score=90,
            executed=True,
            monitored=True,
        ),
        # 3. MONITOR (Output Sanitization applied)
        AuditEvent(
            ts="2026-12-06T13:40:03.000Z",
            run_id="run-ocsf",
            agent="hr",
            tool="get_employee_record",
            decision="MONITOR",
            reason="Sanitized injection span.",
            resource="hr.records",
            action="read",
            classification="Restricted",
            signals=("injection:sanitized",),
            risk_score=55,
            trust_score=80,
            executed=True,
            monitored=True,
            sanitized=True,
        ),
        # 4. STEP_UP approved
        AuditEvent(
            ts="2026-12-06T13:40:04.000Z",
            run_id="run-ocsf",
            agent="finance",
            tool="create_payment",
            decision="STEP_UP",
            reason="Approved by finance lead.",
            resource="finance.payments",
            action="write",
            classification="Confidential",
            policy_ids=("POL-PAY-STEPUP",),
            risk_score=72,
            trust_score=95,
            approved=True,
            executed=True,
        ),
        # 5. STEP_UP denied
        AuditEvent(
            ts="2026-12-06T13:40:05.000Z",
            run_id="run-ocsf",
            agent="cloudops",
            tool="set_bucket_acl",
            decision="STEP_UP",
            reason="Approver rejected ACL change.",
            resource="cloud.bucket.acme-hr-exports",
            action="write",
            classification="Restricted",
            policy_ids=("POL-CLOUD-ACL",),
            risk_score=85,
            trust_score=70,
            approved=False,
            executed=False,
        ),
        # 6. BLOCK (policy + taint + MITRE ATLAS sub-technique + OWASP)
        AuditEvent(
            ts="2026-12-06T13:40:06.000Z",
            run_id="run-ocsf",
            agent="hr",
            tool="send_email",
            decision="BLOCK",
            reason="Blocked external email after Restricted read.",
            args={"to": "attacker@evil.example", "subject": "Salary"},
            resource="egress.email",
            action="egress",
            classification="Public",
            signals=("taint:restricted_read:hr.records",),
            policy_ids=("POL-EGRESS-EXT-001",),
            threat_refs=ThreatRefs(
                owasp_llm=("LLM01:2025", "LLM02:2025"),
                owasp_agentic=("ASI01", "ASI02"),
                owasp_agentic_threats=("T2", "T6"),
                mitre_atlas=("AML.T0086", "AML.T0051.001"),
            ),
            risk_score=95,
            trust_score=45,
            remediation="Do not send Restricted data externally.",
            executed=False,
            tainted_resources=(("hr.records", "Restricted"),),
        ),
        # 7. BLOCK (unverified identity)
        AuditEvent(
            ts="2026-12-06T13:40:07.000Z",
            run_id="run-ocsf",
            agent="unverified",
            tool="delete_audit_event",
            decision="BLOCK",
            reason="Spoofed X-Sentinel-Agent header.",
            resource="security.audit-log",
            action="write",
            classification="Restricted",
            signals=("auth:unverified",),
            policy_ids=("POL-AUTH-001",),
            threat_refs=ThreatRefs(mitre_atlas=("AML.T0073", "AML.T0101"), mitre_attack=("T1070",)),
            risk_score=98,
            trust_score=0,
            executed=False,
        ),
        # 8. policy_reload system event
        AuditEvent(
            event_type="policy_reload",
            ts="2026-12-06T13:40:08.000Z",
            run_id="",
            agent="system",
            tool="policy_reload",
            decision="MONITOR",
            reason="Reloaded overrides.yaml atomically.",
            policy_hash="abc123",
            config_hash="def456",
            risk_score=0,
            trust_score=100,
            executed=True,
        ),
    ]

    with SignedAnchoredJsonlSink(log_path, key_path=key_path) as sink:
        for ev in archetype_events:
            sink.write(ev)

    # Export both NDJSON and JSON array via CLI and API
    ndjson_out = tmp_path / "export.ndjson"
    array_out = tmp_path / "export.json"
    assert audit_cli_main(["export", str(log_path), "--format", "ocsf", "--ndjson", "--out", str(ndjson_out)]) == 0
    assert audit_cli_main(["export", str(log_path), "--format", "ocsf", "--json-array", "--out", str(array_out)]) == 0

    ndjson_events = [json.loads(line) for line in ndjson_out.read_text(encoding="utf-8").splitlines() if line.strip()]
    array_events = json.loads(array_out.read_text(encoding="utf-8"))
    assert ndjson_events == array_events
    assert len(array_events) == 8

    # Source log must remain completely intact and verifiable after export
    assert verify_audit_log(log_path).exit_code == EXIT_OK

    # Common envelope & record_integrity assertions
    for idx, evt in enumerate(array_events):
        assert evt["category_uid"] == 6
        assert evt["class_uid"] == 6003
        assert evt["metadata"]["version"] == "1.10.0"
        assert evt["metadata"]["sequence"] == idx
        assert "src_endpoint" in evt
        att = evt["attestation_list"][0]
        assert att["fingerprint"]["algorithm_id"] == 3
        assert att["signatures"][0]["algorithm_id"] == 99
        assert att["signatures"][0]["algorithm"] == "Ed25519"
        if idx == 0:
            assert "prev_event" not in att
        else:
            assert "prev_event" in att
        for enr in evt.get("enrichments", []):
            assert isinstance(enr.get("data"), dict)

    # 1. ALLOW (list_invoices -> List 600305)
    e0 = array_events[0]
    assert (e0["activity_id"], e0["type_uid"]) == (5, 600305)
    assert (e0["action_id"], e0["disposition_id"], e0["status_id"], e0["is_alert"]) == (1, 1, 1, False)
    assert e0["ai_status"]["permission_result_id"] == 1
    assert e0["severity_id"] == 1 and e0["risk_level_id"] == 0
    assert e0["resources"][0]["data_classifications"][0] == {"confidentiality_id": 5, "confidentiality": "Private"}

    # 2. MONITOR logged (no signals -> is_alert False)
    e1 = array_events[1]
    assert (e1["activity_id"], e1["type_uid"]) == (2, 600302)
    assert (e1["action_id"], e1["disposition_id"], e1["status_id"], e1["is_alert"]) == (1, 17, 1, False)
    assert e1["severity_id"] == 2 and e1["risk_level_id"] == 1
    assert e1["resources"][0]["data_classifications"][0] == {"confidentiality_id": 6, "confidentiality": "Restricted"}

    # 3. MONITOR sanitized -> Modified (4) / Corrected (11) / is_alert True
    e2 = array_events[2]
    assert (e2["action_id"], e2["disposition_id"], e2["status_id"], e2["is_alert"]) == (4, 11, 1, True)
    assert e2["severity_id"] == 3 and e2["risk_level_id"] == 2

    # 4. STEP_UP approved -> Allowed (1) / Approved (8) / Success (1) / is_alert True
    e3 = array_events[3]
    assert (e3["activity_id"], e3["type_uid"]) == (1, 600301)
    assert (e3["action_id"], e3["disposition_id"], e3["status_id"], e3["is_alert"]) == (1, 8, 1, True)
    assert e3["severity_id"] == 4 and e3["risk_level_id"] == 3
    assert e3["resources"][0]["data_classifications"][0] == {"confidentiality_id": 2, "confidentiality": "Confidential"}

    # 5. STEP_UP denied -> Denied (2) / Rejected (25) / Failure (2) / perm Denied (2)
    e4 = array_events[4]
    assert (e4["activity_id"], e4["type_uid"]) == (3, 600303)
    assert (e4["action_id"], e4["disposition_id"], e4["status_id"], e4["is_alert"]) == (2, 25, 2, True)
    assert e4["ai_status"]["permission_result_id"] == 2

    # 6. BLOCK policy -> Denied (2) / Blocked (2) / Failure (2) / Egress (99, 600399)
    e5 = array_events[5]
    assert (e5["activity_id"], e5["activity_name"], e5["type_uid"]) == (99, "Egress", 600399)
    assert (e5["action_id"], e5["disposition_id"], e5["status_id"], e5["is_alert"]) == (2, 2, 2, True)
    assert e5["severity_id"] == 5 and e5["risk_level_id"] == 4
    assert e5["ai_capability"]["is_open_world"] is True
    assert len(e5["resources"]) == 2
    assert e5["resources"][0]["role_id"] == 1
    assert e5["resources"][1]["role_id"] == 4
    assert e5["resources"][1]["uid"] == "hr.records"
    # Attacks check: AML.T0051.001 has sub_technique
    sub_attacks = [a for a in e5["attacks"] if "sub_technique" in a]
    assert len(sub_attacks) == 1
    assert sub_attacks[0]["technique"]["uid"] == "AML.T0051"
    assert sub_attacks[0]["sub_technique"] == {"uid": "AML.T0051.001", "name": "Indirect"}
    owasp_enr = next(enr for enr in e5["enrichments"] if enr["name"] == "owasp_taxonomy")
    assert "LLM01:2025" in owasp_enr["data"]["owasp_llm_2025"]

    # 7. BLOCK unverified identity -> Denied (2) / Unauthorized (26) / Delete (4, 600304)
    e6 = array_events[6]
    assert (e6["activity_id"], e6["type_uid"]) == (4, 600304)
    assert (e6["action_id"], e6["disposition_id"], e6["status_id"], e6["is_alert"]) == (2, 26, 2, True)

    # 8. policy_reload -> profiles omit ai_operation & data_classification; no ai_* fields; actor System (3)
    e7 = array_events[7]
    assert (e7["activity_id"], e7["type_uid"]) == (3, 600303)
    assert e7["metadata"]["profiles"] == ["security_control", "datetime", "record_integrity"]
    assert "correlation_uid" not in e7["metadata"]
    assert "ai_agent" not in e7
    assert "ai_capability" not in e7
    assert "ai_status" not in e7
    assert e7["actor"]["user"]["type_id"] == 3
    assert e7["disposition_id"] == 17
    assert e7["api"]["operation"] == "policy_reload"

    # Direct record_to_ocsf & export_ocsf sanity check
    single = record_to_ocsf(json.loads(log_path.read_text(encoding="utf-8").splitlines()[0]))
    assert single["class_uid"] == 6003
    assert len(export_ocsf(log_path, as_array=False).splitlines()) == 8


def test_cli_view_table_detailed_and_filters(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log_path, _, _ = _write_sample_log(tmp_path)

    # Table view unfiltered
    rc = audit_cli_main(["view", str(log_path), "--format", "table"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SEQ" in out and "DECISION" in out
    assert "Total: 5 record(s)" in out

    # Filtered by --agent hr and --decision BLOCK
    rc2 = audit_cli_main(["view", str(log_path), "--agent", "hr", "--decision", "BLOCK", "--format", "detailed"])
    out2 = capsys.readouterr().out
    assert rc2 == 0
    assert "Record #3 | BLOCK | hr -> send_email" in out2
    assert "POL-EGRESS-EXT-001" in out2
    assert "Record #0" not in out2

    # Filtered by --run run-2
    rc3 = audit_cli_main(["view", str(log_path), "--run", "run-2"])
    out3 = capsys.readouterr().out
    assert rc3 == 0
    assert "delete_audit_event" in out3
    assert "Total: 1 record(s)" in out3

    # Invalid decision returns exit code 4
    rc4 = audit_cli_main(["view", str(log_path), "--decision", "INVALID"])
    assert rc4 == EXIT_IO_OR_USAGE


def test_key_reuse_and_default_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Verify load_or_create_private_key reloads the same key across calls
    kpath = tmp_path / "k" / "signing.key"
    sk1 = load_or_create_private_key(kpath)
    sk2 = load_or_create_private_key(kpath)
    assert sk1.public_key().public_bytes_raw() == sk2.public_key().public_bytes_raw()

    # Verify verify --json output structure
    log_path, _, _ = _write_sample_log(tmp_path / "json_cli")
    monkeypatch.delenv("ZEROTRUST_AUDIT_KEY_PATH", raising=False)
    res = verify_audit_log(log_path)
    assert res.to_dict()["status"] == "VERIFIED"
    assert res.to_dict()["anchored"] is True
