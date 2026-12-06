#!/usr/bin/env python3
"""Reproducibly download, verify, and QUInt8-quantize the ONNX prompt-injection classifier.

Pins Horizon-Labs/prompt-injection-guard-small at commit
`b8913c48ad49cc55f5bd021410ea9af57583d937`, verifies the official
`onnx/model_quantized.onnx` SHA-256 digest before quantization, applies
per-channel QUInt8 dynamic MatMul quantization via ONNX Runtime, and writes
`model.onnx`, `tokenizer.json`, and `config.json` to `--output-dir`.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import tempfile
import urllib.request
from pathlib import Path

DEFAULT_REPO_ID = "Horizon-Labs/prompt-injection-guard-small"
DEFAULT_REVISION = "b8913c48ad49cc55f5bd021410ea9af57583d937"
DEFAULT_MODEL_FILE = "onnx/model_quantized.onnx"
DEFAULT_EXPECTED_SHA256 = "5e4511b71f5010358ea714c3dd829187f3c11f3dbbf7f59bf5746b74ed804ef7"
DEFAULT_OUTPUT_DIR = Path("models/horizon-small-quint8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_hf_file(repo_id: str, revision: str, filename: str, dest: Path) -> Path:
    """Download a pinned Hugging Face file without requiring authentication."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        from huggingface_hub import hf_hub_download

        cached = hf_hub_download(
            repo_id=repo_id,
            filename=filename,
            revision=revision,
            token=False,
        )
        shutil.copy2(cached, dest)
        return dest
    except ImportError:
        url = f"https://huggingface.co/{repo_id}/resolve/{revision}/{filename}"
        with urllib.request.urlopen(url, timeout=120) as resp, dest.open("wb") as out:
            shutil.copyfileobj(resp, out)
        return dest


def prepare_model(
    *,
    repo_id: str = DEFAULT_REPO_ID,
    revision: str = DEFAULT_REVISION,
    expected_sha256: str = DEFAULT_EXPECTED_SHA256,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    skip_quantize: bool = False,
) -> Path:
    """Download pinned model files, verify SHA-256, quantize MatMul to QUInt8, and save artifacts."""
    from onnxruntime.quantization import QuantType, quantize_dynamic

    output_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="zerotrust-onnx-prep-") as tmp:
        tmp_dir = Path(tmp)
        raw_model_path = download_hf_file(repo_id, revision, DEFAULT_MODEL_FILE, tmp_dir / "model_quantized.onnx")
        actual_sha256 = sha256_file(raw_model_path)
        if expected_sha256 and actual_sha256 != expected_sha256:
            raise ValueError(
                f"SHA-256 mismatch for {DEFAULT_MODEL_FILE}: expected {expected_sha256}, got {actual_sha256}"
            )

        tokenizer_tmp = download_hf_file(repo_id, revision, "tokenizer.json", tmp_dir / "tokenizer.json")
        config_tmp = download_hf_file(repo_id, revision, "config.json", tmp_dir / "config.json")

        out_model = output_dir / "model.onnx"
        if skip_quantize:
            shutil.copy2(raw_model_path, out_model)
        else:
            quantize_dynamic(
                model_input=str(raw_model_path),
                model_output=str(out_model),
                op_types_to_quantize=["MatMul"],
                weight_type=QuantType.QUInt8,
                per_channel=True,
            )

        shutil.copy2(tokenizer_tmp, output_dir / "tokenizer.json")
        shutil.copy2(config_tmp, output_dir / "config.json")

    return out_model


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download, verify, and QUInt8-quantize Horizon-Labs/prompt-injection-guard-small."
    )
    parser.add_argument("--repo-id", default=DEFAULT_REPO_ID, help="Hugging Face model repository ID.")
    parser.add_argument("--revision", default=DEFAULT_REVISION, help="Pinned Git commit SHA on Hugging Face.")
    parser.add_argument(
        "--expected-sha256",
        default=DEFAULT_EXPECTED_SHA256,
        help="Expected SHA-256 hex digest of onnx/model_quantized.onnx.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Destination directory for model.onnx, tokenizer.json, and config.json.",
    )
    parser.add_argument(
        "--skip-quantize",
        action="store_true",
        help="Copy verified official onnx/model_quantized.onnx unchanged (gather_only fallback).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_model = prepare_model(
        repo_id=args.repo_id,
        revision=args.revision,
        expected_sha256=args.expected_sha256,
        output_dir=args.output_dir,
        skip_quantize=args.skip_quantize,
    )
    for filename in ("model.onnx", "tokenizer.json", "config.json"):
        path = args.output_dir / filename
        print(f"{path}: {path.stat().st_size:,} bytes, sha256={sha256_file(path)}")
    print(f"Prepared ONNX classifier at {out_model}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
