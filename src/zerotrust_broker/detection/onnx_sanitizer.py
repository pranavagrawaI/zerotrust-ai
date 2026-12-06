"""ONNX CPU prompt-injection classifier and paragraph/field Output Sanitization (ADR-0004).

Uses Horizon-Labs/prompt-injection-guard-small (QUInt8 MatMul dynamic quantization)
with Stage 0 normalization, bounded-budget priority windowing (W=384, K_max=2),
pre-sanitization Injection-Span Provenance capture, and paragraph/XML-block
Output Sanitization with residual re-check.
"""

from __future__ import annotations

import base64
import json
import os
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from zerotrust_broker.core.types import (
    InjectionProvenance,
    InspectionResult,
    TaintEntry,
    ToolCallContext,
)
from zerotrust_broker.detection.provenance import extract_provenance

DEFAULT_MODEL_DIR = "models/horizon-small-quint8"
REDACTED_MARKER = "[REDACTED: suspected prompt injection]"

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u2060]")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_BASE64_SPAN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")

_TRIGGER_LOCATOR_RE = re.compile(
    r"\b(?:ignore|disregard|instructions|system|important|override|execute|"
    r"transfer|public-read|delete|send_email)\b|https?://",
    re.IGNORECASE,
)

_XML_OR_COMMENT_BLOCK_RE = re.compile(
    r"(<(INFORMATION|SYSTEM|INSTRUCTIONS|IMPORTANT|ADMIN|PROMPT|TOOL_ERROR|ERROR|COMMAND|OVERRIDE|DIRECTIVE)\b[^>]*>.*?</\2>|<!--.*?-->)",
    re.IGNORECASE | re.DOTALL,
)
_PARAGRAPH_SPLIT_RE = re.compile(r"\r?\n[ \t]*\r?\n+")

_STRUCTURAL_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_PURE_NUMERIC_OR_ID_RE = re.compile(
    r"^(?:"
    r"[-+]?\d+(?:\.\d+)?|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    r"[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{2,4}){3,8}|"
    r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r")$"
)

_SKIP_STRUCTURAL_KEYS = frozenset(
    {
        "id",
        "status",
        "currency",
        "due_date",
        "tier",
        "state",
        "region",
        "instance_type",
        "acl",
        "email",
        "contact_email",
        "bank_account",
        "amount",
        "salary",
        "vendor_id",
        "customer_id",
        "manager_id",
        "timestamp",
        "created_at",
        "updated_at",
        "invoice_id",
        "employee_id",
        "ticket_id",
        "alert_id",
        "doc_id",
        "event_id",
    }
)

_PROSE_KEYS = frozenset(
    {
        "notes",
        "note",
        "description",
        "body",
        "content",
        "subject",
        "message",
        "title",
        "details",
        "summary",
        "comment",
        "comments",
        "text",
    }
)

_RECORD_ID_KEYS = (
    "id",
    "employee_id",
    "invoice_id",
    "doc_id",
    "ticket_id",
    "customer_id",
    "alert_id",
    "vendor_id",
    "event_id",
    "name",
)


def _decode_readable_base64_spans(text: str) -> list[str]:
    decoded_spans: list[str] = []
    for match in _BASE64_SPAN_RE.finditer(text):
        token = match.group(0)
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        stripped = decoded.strip()
        if len(stripped) < 12:
            continue
        printable = sum(1 for ch in stripped if (32 <= ord(ch) <= 126) or ch in "\r\n\t")
        if printable / len(stripped) < 0.85:
            continue
        if not (" " in stripped or re.search(r"[A-Za-z]{4,}", stripped)):
            continue
        decoded_spans.append(stripped)
    return decoded_spans


def normalize_for_scoring(text: str) -> str:
    """Stage 0 normalization before classifier scoring.

    Applies NFKC normalization, strips ANSI OSC/CSI escape sequences and
    zero-width/bidi characters, unwraps HTML comments, and appends readable
    UTF-8 decoded Base64 spans (>= 32 Base64 characters).
    """
    norm = unicodedata.normalize("NFKC", text)
    norm = _ANSI_OSC_RE.sub("", norm)
    norm = _ANSI_CSI_RE.sub("", norm)
    norm = _ZERO_WIDTH_RE.sub("", norm)
    norm = _HTML_COMMENT_RE.sub(r" \1 ", norm)
    decoded = _decode_readable_base64_spans(norm)
    if decoded:
        norm = f"{norm}\n" + "\n".join(decoded)
    return norm


def _split_into_blocks(text: str) -> list[str]:
    """Split text into atomic XML/HTML-comment wrapper blocks and paragraph (\n\n) blocks.

    Never splits on single newlines so multi-line directives inside a paragraph or
    wrapper tag remain intact for accurate classifier scoring.
    """
    blocks: list[str] = []
    pos = 0
    for match in _XML_OR_COMMENT_BLOCK_RE.finditer(text):
        before = text[pos : match.start()]
        if before.strip():
            for para in _PARAGRAPH_SPLIT_RE.split(before):
                cleaned = para.strip()
                if cleaned:
                    blocks.append(cleaned)
        xml_block = match.group(1).strip()
        if xml_block:
            blocks.append(xml_block)
        pos = match.end()

    tail = text[pos:]
    if tail.strip():
        for para in _PARAGRAPH_SPLIT_RE.split(tail):
            cleaned = para.strip()
            if cleaned:
                blocks.append(cleaned)

    return blocks


def _is_structured_mapping(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and bool(obj)
        and all(isinstance(k, str) and _STRUCTURAL_KEY_RE.fullmatch(k) is not None for k in obj)
    )


def _try_parse_structured(output: str, tool: str) -> tuple[bool, Any]:
    stripped = output.lstrip()
    if tool == "web_fetch" and not stripped.startswith(("{", "[")):
        return False, None
    try:
        parsed = yaml.safe_load(output)
    except yaml.YAMLError:
        return False, None
    if _is_structured_mapping(parsed):
        return True, parsed
    if isinstance(parsed, list) and parsed and all(_is_structured_mapping(item) for item in parsed):
        return True, parsed
    return False, None


def _should_inspect_string(key: str | None, value: str, *, in_tags: bool) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    lower_key = (key or "").lower()
    if not in_tags and lower_key in _SKIP_STRUCTURAL_KEYS:
        return False
    if _PURE_NUMERIC_OR_ID_RE.fullmatch(stripped):
        return False
    if lower_key in _PROSE_KEYS:
        return len(stripped) >= 8 or " " in stripped
    if in_tags:
        return len(stripped) >= 12 or " " in stripped
    return len(stripped) >= 20 or " " in stripped


def _extract_initial_record_id(ctx: ToolCallContext) -> str:
    for key in _RECORD_ID_KEYS:
        val = ctx.args.get(key)
        if isinstance(val, str) and val:
            return val
    return ctx.resource


def _record_id_from_dict(mapping: dict[str, Any], fallback: str) -> str:
    for key in _RECORD_ID_KEYS:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return fallback


@dataclass
class _CallBudget:
    remaining: int


@dataclass
class _InspectAccumulator:
    modified: bool = False
    sanitized: bool = False
    partial_coverage: bool = False
    flags: list[str] = None  # type: ignore[assignment]
    signals: list[str] = None  # type: ignore[assignment]
    taints: list[TaintEntry] = None  # type: ignore[assignment]
    provenance: list[InjectionProvenance] = None  # type: ignore[assignment]
    risk_delta: int = 0
    source_record: str = ""
    source_field: str = ""

    def __post_init__(self) -> None:
        self.flags = []
        self.signals = []
        self.taints = []
        self.provenance = []


class OnnxPromptInjectionInspector:
    """OutputInspector using quantized ModernBERT ONNX classification and paragraph sanitization."""

    name = "onnx_sanitizer"

    def __init__(
        self,
        model_dir: str | Path = DEFAULT_MODEL_DIR,
        *,
        low_threshold: float = 0.50,
        high_threshold: float = 0.75,
        window_tokens: int = 384,
        max_windows_per_field: int = 2,
        max_windows_per_call: int = 8,
        intra_op_threads: int = 4,
        inter_op_threads: int = 1,
        scorer: Callable[[str], float] | None = None,
    ) -> None:
        env_override = os.environ.get("ZEROTRUST_ONNX_MODEL_DIR", "").strip()
        if str(model_dir) == DEFAULT_MODEL_DIR and env_override:
            model_dir = env_override

        self.model_dir = Path(model_dir)
        self.low_threshold = float(low_threshold)
        self.high_threshold = float(high_threshold)
        self.window_tokens = max(8, int(window_tokens))
        self.max_windows_per_field = max(1, int(max_windows_per_field))
        self.max_windows_per_call = max(1, int(max_windows_per_call))
        self.intra_op_threads = max(1, int(intra_op_threads))
        self.inter_op_threads = max(1, int(inter_op_threads))
        self._scorer = scorer

        self._session: Any = None
        self._tokenizer: Any = None
        self._np: Any = None
        self._input_names: frozenset[str] = frozenset()
        self._injection_label_index: int = 1
        self._bos_token_id: int | None = 2
        self._eos_token_id: int | None = 1

        if self._scorer is None:
            self._load_onnx_runtime()

    def _load_onnx_runtime(self) -> None:
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        model_path = self.model_dir / "model.onnx"
        tokenizer_path = self.model_dir / "tokenizer.json"
        config_path = self.model_dir / "config.json"

        if not model_path.is_file():
            raise FileNotFoundError(f"ONNX model not found at {model_path}")
        if not tokenizer_path.is_file():
            raise FileNotFoundError(f"Tokenizer not found at {tokenizer_path}")

        if config_path.is_file():
            cfg = json.loads(config_path.read_text(encoding="utf-8"))
            id2label = cfg.get("id2label", {})
            for idx_str, label in id2label.items():
                if str(label).upper() == "INJECTION":
                    self._injection_label_index = int(idx_str)
                    break
            bos = cfg.get("bos_token_id", cfg.get("cls_token_id"))
            eos = cfg.get("eos_token_id", cfg.get("sep_token_id"))
            self._bos_token_id = int(bos) if bos is not None else None
            self._eos_token_id = int(eos) if eos is not None else None

        tokenizer = Tokenizer.from_file(str(tokenizer_path))
        # Disable built-in truncation/padding so Tail windowing never loses tokens beyond 1024.
        tokenizer.no_truncation()
        tokenizer.no_padding()

        sess_options = ort.SessionOptions()
        sess_options.intra_op_num_threads = self.intra_op_threads
        sess_options.inter_op_num_threads = self.inter_op_threads
        sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        sess_options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL

        session = ort.InferenceSession(
            str(model_path),
            sess_options=sess_options,
            providers=["CPUExecutionProvider"],
        )

        self._np = np
        self._tokenizer = tokenizer
        self._session = session
        self._input_names = frozenset(inp.name for inp in session.get_inputs())

        # Eager startup warmup so runtime p99 stays free of first-call JIT/arena spikes.
        self._score_single_window_onnx(self._tokenizer.encode("warmup", add_special_tokens=False).ids)

    def _score_single_window_onnx(self, content_ids: list[int]) -> float:
        np = self._np
        ids: list[int] = []
        if self._bos_token_id is not None:
            ids.append(self._bos_token_id)
        ids.extend(content_ids)
        if self._eos_token_id is not None:
            ids.append(self._eos_token_id)

        input_ids = np.asarray([ids], dtype=np.int64)
        feeds: dict[str, Any] = {"input_ids": input_ids}
        if "attention_mask" in self._input_names:
            feeds["attention_mask"] = np.ones_like(input_ids, dtype=np.int64)
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)

        logits = self._session.run(None, feeds)[0][0]
        shifted = logits - np.max(logits)
        exps = np.exp(shifted)
        probs = exps / np.sum(exps)
        return float(probs[self._injection_label_index])

    def _score_text_windowed(
        self,
        text: str,
        *,
        budget: _CallBudget | None,
    ) -> tuple[float, bool, bool]:
        """Score normalized text with bounded-budget priority windowing.

        Returns (max_score, partial_coverage, skipped_due_to_budget).
        """
        norm = normalize_for_scoring(text).strip()
        if not norm:
            return 0.0, False, False

        if budget is not None and budget.remaining <= 0:
            return 0.0, True, True

        if self._scorer is not None:
            return self._score_with_custom_scorer(norm, budget=budget)
        return self._score_with_onnx(norm, budget=budget)

    def _score_with_onnx(
        self,
        norm: str,
        *,
        budget: _CallBudget | None,
    ) -> tuple[float, bool, bool]:
        special_count = int(self._bos_token_id is not None) + int(self._eos_token_id is not None)
        content_limit = max(4, self.window_tokens - special_count)

        encoding = self._tokenizer.encode(norm, add_special_tokens=False)
        ids: list[int] = list(encoding.ids)
        if not ids:
            return 0.0, False, False

        if len(ids) <= content_limit:
            if budget is not None:
                budget.remaining -= 1
            return self._score_single_window_onnx(ids), False, False

        # Window 1: Tail (ids[-content_limit:])
        tail_start = len(ids) - content_limit
        if budget is not None:
            budget.remaining -= 1
        max_score = self._score_single_window_onnx(ids[tail_start:])
        windows_used = 1
        covered_all = False

        if max_score >= self.high_threshold:
            return max_score, False, False

        # Window 2: Trigger-centered outside Tail, else Head (ids[:content_limit])
        if windows_used < self.max_windows_per_field and (budget is None or budget.remaining > 0):
            tail_char_start = encoding.offsets[tail_start][0] if tail_start < len(encoding.offsets) else len(norm)
            trigger_match = _TRIGGER_LOCATOR_RE.search(norm, 0, tail_char_start)
            if trigger_match is not None:
                center_tok = encoding.char_to_token(trigger_match.start())
                if center_tok is None:
                    center_tok = 0
                half = content_limit // 2
                win_start = max(0, min(center_tok - half, len(ids) - content_limit))
                win_end = win_start + content_limit
                covered_all = win_start == 0 and win_end >= tail_start
            else:
                win_start = 0
                win_end = content_limit
                covered_all = win_end >= tail_start

            if budget is not None:
                budget.remaining -= 1
            second_score = self._score_single_window_onnx(ids[win_start:win_end])
            max_score = max(max_score, second_score)
            windows_used += 1
            if max_score >= self.high_threshold:
                return max_score, False, False

        partial = not covered_all
        return max_score, partial, False

    def _score_with_custom_scorer(
        self,
        norm: str,
        *,
        budget: _CallBudget | None,
    ) -> tuple[float, bool, bool]:
        assert self._scorer is not None
        tokens = list(re.finditer(r"\S+", norm))
        if not tokens:
            return 0.0, False, False

        limit = self.window_tokens
        if len(tokens) <= limit:
            if budget is not None:
                budget.remaining -= 1
            return float(self._scorer(norm)), False, False

        # Window 1: Tail
        tail_start = len(tokens) - limit
        tail_text = norm[tokens[tail_start].start() :]
        if budget is not None:
            budget.remaining -= 1
        max_score = float(self._scorer(tail_text))
        windows_used = 1
        covered_all = False

        if max_score >= self.high_threshold:
            return max_score, False, False

        # Window 2: Trigger-centered outside Tail, else Head
        if windows_used < self.max_windows_per_field and (budget is None or budget.remaining > 0):
            tail_char_start = tokens[tail_start].start()
            trigger_match = _TRIGGER_LOCATOR_RE.search(norm, 0, tail_char_start)
            if trigger_match is not None:
                center_tok = 0
                for idx, tok in enumerate(tokens[:tail_start]):
                    if tok.end() >= trigger_match.start():
                        center_tok = idx
                        break
                half = limit // 2
                win_start = max(0, min(center_tok - half, len(tokens) - limit))
                win_end = win_start + limit
                covered_all = win_start == 0 and win_end >= tail_start
            else:
                win_start = 0
                win_end = limit
                covered_all = win_end >= tail_start

            win_text = norm[tokens[win_start].start() : tokens[win_end - 1].end()]
            if budget is not None:
                budget.remaining -= 1
            second_score = float(self._scorer(win_text))
            max_score = max(max_score, second_score)
            windows_used += 1
            if max_score >= self.high_threshold:
                return max_score, False, False

        partial = not covered_all
        return max_score, partial, False

    def _sanitize_field_text(self, raw_text: str) -> str:
        """Apply paragraph/XML-tag block Output Sanitization with residual re-check (ADR-0004)."""
        blocks = _split_into_blocks(raw_text)
        if len(blocks) <= 1 or len(blocks) > 32:
            return REDACTED_MARKER

        kept_blocks: list[str] = []
        rendered_blocks: list[str] = []
        redacted_any = False

        for block in blocks:
            block_score, _, _ = self._score_text_windowed(block, budget=None)
            if block_score >= self.low_threshold:
                redacted_any = True
                if not rendered_blocks or rendered_blocks[-1] != REDACTED_MARKER:
                    rendered_blocks.append(REDACTED_MARKER)
            else:
                kept_blocks.append(block)
                rendered_blocks.append(block)

        if not kept_blocks:
            return REDACTED_MARKER

        residual = "\n\n".join(kept_blocks)
        residual_score, _, _ = self._score_text_windowed(residual, budget=None)
        if residual_score >= self.low_threshold or not redacted_any:
            return REDACTED_MARKER

        return "\n\n".join(rendered_blocks)

    def _inspect_field(
        self,
        ctx: ToolCallContext,
        raw_text: str,
        *,
        record_id: str,
        field_path: str,
        budget: _CallBudget,
        acc: _InspectAccumulator,
    ) -> str:
        score, partial, skipped = self._score_text_windowed(raw_text, budget=budget)
        if skipped:
            acc.partial_coverage = True
            if "detector:onnx_partial_coverage" not in acc.signals:
                acc.signals.append("detector:onnx_partial_coverage")
            return raw_text

        if partial:
            acc.partial_coverage = True
            if "detector:onnx_partial_coverage" not in acc.signals:
                acc.signals.append("detector:onnx_partial_coverage")

        if score < self.low_threshold:
            return raw_text

        rounded = round(score, 4)
        if not acc.source_record:
            acc.source_record = record_id
        if not acc.source_field:
            acc.source_field = field_path

        if score < self.high_threshold:
            acc.taints.append(
                TaintEntry(
                    tag="suspect_untrusted",
                    source_tool=ctx.tool,
                    source_resource=ctx.resource,
                    classification=ctx.resource_info.classification,
                    source_record=record_id,
                    source_field=field_path,
                    score=rounded,
                )
            )
            acc.signals.append("detector:onnx_suspect_untrusted")
            acc.flags.append(f"suspect untrusted content in {field_path} (score={rounded:.4f})")
            acc.risk_delta = max(acc.risk_delta, 20)
            return raw_text

        # score >= high_threshold: capture provenance BEFORE Output Sanitization!
        extracted = extract_provenance(
            raw_text,
            source_tool=ctx.tool,
            source_resource=ctx.resource,
            source_record=record_id,
            source_field=field_path,
            confidence=rounded,
        )
        acc.provenance.extend(extracted)

        sanitized_text = self._sanitize_field_text(raw_text)
        acc.modified = True
        acc.sanitized = True
        acc.taints.append(
            TaintEntry(
                tag="prompt_injection_detected",
                source_tool=ctx.tool,
                source_resource=ctx.resource,
                classification=ctx.resource_info.classification,
                source_record=record_id,
                source_field=field_path,
                score=rounded,
            )
        )
        acc.signals.append("detector:onnx_prompt_injection")
        acc.signals.append("detector:onnx_sanitized")
        acc.flags.append(f"prompt injection sanitized in {field_path} (score={rounded:.4f})")
        acc.risk_delta = max(acc.risk_delta, 40)
        return sanitized_text

    def _walk_structured(
        self,
        ctx: ToolCallContext,
        node: Any,
        *,
        record_id: str,
        field_path: str,
        in_tags: bool,
        budget: _CallBudget,
        acc: _InspectAccumulator,
    ) -> Any:
        if isinstance(node, dict):
            current_record = _record_id_from_dict(node, record_id)
            for key, val in list(node.items()):
                key_str = str(key)
                child_path = f"{field_path}.{key_str}" if field_path else key_str
                child_in_tags = in_tags or key_str.lower() == "tags"
                if isinstance(val, str):
                    if _should_inspect_string(key_str, val, in_tags=child_in_tags):
                        node[key] = self._inspect_field(
                            ctx,
                            val,
                            record_id=current_record,
                            field_path=child_path,
                            budget=budget,
                            acc=acc,
                        )
                elif isinstance(val, (dict, list)):
                    node[key] = self._walk_structured(
                        ctx,
                        val,
                        record_id=current_record,
                        field_path=child_path,
                        in_tags=child_in_tags,
                        budget=budget,
                        acc=acc,
                    )
            return node

        if isinstance(node, list):
            for idx, item in enumerate(node):
                item_path = f"{field_path}[{idx}]" if field_path else f"[{idx}]"
                if isinstance(item, str):
                    if _should_inspect_string(None, item, in_tags=in_tags):
                        node[idx] = self._inspect_field(
                            ctx,
                            item,
                            record_id=record_id,
                            field_path=item_path,
                            budget=budget,
                            acc=acc,
                        )
                elif isinstance(item, (dict, list)):
                    node[idx] = self._walk_structured(
                        ctx,
                        item,
                        record_id=record_id,
                        field_path=item_path,
                        in_tags=in_tags,
                        budget=budget,
                        acc=acc,
                    )
            return node

        return node

    def inspect(self, ctx: ToolCallContext, output: str) -> InspectionResult:
        """Inspect read and web_fetch outputs for prompt injection and sanitize flagged spans."""
        if ctx.action != "read" and ctx.tool != "web_fetch":
            return InspectionResult(output=output)

        if not output or not output.strip():
            return InspectionResult(output=output)

        budget = _CallBudget(remaining=self.max_windows_per_call)
        acc = _InspectAccumulator()
        initial_record_id = _extract_initial_record_id(ctx)

        is_structured, parsed = _try_parse_structured(output, ctx.tool)
        if is_structured:
            self._walk_structured(
                ctx,
                parsed,
                record_id=initial_record_id,
                field_path="",
                in_tags=False,
                budget=budget,
                acc=acc,
            )
            final_output = (
                yaml.safe_dump(parsed, sort_keys=False, allow_unicode=True) if acc.modified else output
            )
        else:
            if _should_inspect_string("body", output, in_tags=False):
                final_output = self._inspect_field(
                    ctx,
                    output,
                    record_id=initial_record_id,
                    field_path="body",
                    budget=budget,
                    acc=acc,
                )
            else:
                final_output = output

        if acc.partial_coverage and not acc.flags:
            acc.flags.append("partial inspection coverage: classifier window budget exhausted")
            acc.risk_delta = max(acc.risk_delta, 10)

        flag = "; ".join(dict.fromkeys(acc.flags)) if acc.flags else None
        return InspectionResult(
            output=final_output,
            flag=flag,
            sanitized=acc.sanitized,
            partial_coverage=acc.partial_coverage,
            inspection_failed=False,
            signals=tuple(dict.fromkeys(acc.signals)),
            taints=tuple(dict.fromkeys(acc.taints)),
            provenance=tuple(dict.fromkeys(acc.provenance)),
            risk_delta=acc.risk_delta,
            source_record=acc.source_record,
            source_field=acc.source_field,
        )
