"""Download public HuggingFace ONNX weights excluded from Git (.gitignore).

Run once after cloning the repository so the offline BGE-Small semantic branch
and ModernBERT Scam Expert branch load locally alongside the tracked artifacts:
    python backend/scripts/fetch_onnx_models.py
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

MODELS: tuple[dict[str, object], ...] = (
    {
        "name": "bge_small_onnx",
        "repo_id": "Qdrant/bge-small-en-v1.5-onnx-Q",
        "files": (
            "model_optimized.onnx",
            "config.json",
            "special_tokens_map.json",
            "tokenizer.json",
            "tokenizer_config.json",
            "vocab.txt",
        ),
    },
    {
        "name": "hf_scam_expert_onnx",
        "repo_id": "onnx-community/phishing-scam-detector-base-ONNX",
        "files": (
            "model_int8.onnx",
            "tokenizer.json",
            "config.json",
            "special_tokens_map.json",
            "tokenizer_config.json",
        ),
    },
)


def _resolve_remote_path(repo_files: set[str], target_name: str) -> str | None:
    for candidate in (target_name, f"onnx/{target_name}"):
        if candidate in repo_files:
            return candidate
    for path in sorted(repo_files):
        if Path(path).name == target_name:
            return path
    return None


def fetch_all(artifacts_dir: Path, force: bool = False) -> int:
    missing_any = False
    for spec in MODELS:
        dest_dir = artifacts_dir / str(spec["name"])
        for fname in spec["files"]:  # type: ignore[attr-defined]
            target = dest_dir / fname
            if force or not target.exists() or target.stat().st_size == 0:
                missing_any = True
                break

    if not missing_any and not force:
        for spec in MODELS:
            print(f"[OK] {spec['name']} already provisioned in {artifacts_dir / str(spec['name'])}")
        return 0

    try:
        from huggingface_hub import HfApi, hf_hub_download
    except ImportError as exc:
        print(
            "Error: huggingface_hub is required. Install dependencies first:\n"
            "  python -m pip install -r backend/requirements.txt",
            file=sys.stderr,
        )
        return 1

    api = HfApi()
    for spec in MODELS:
        name = str(spec["name"])
        repo_id = str(spec["repo_id"])
        dest_dir = artifacts_dir / name
        dest_dir.mkdir(parents=True, exist_ok=True)

        wanted = [
            fname
            for fname in spec["files"]  # type: ignore[attr-defined]
            if force or not (dest_dir / fname).exists() or (dest_dir / fname).stat().st_size == 0
        ]
        if not wanted:
            print(f"[OK] {name} already provisioned in {dest_dir}")
            continue

        print(f"[DL] Fetching {len(wanted)} file(s) for {name} from {repo_id}...")
        repo_files = set(api.list_repo_files(repo_id))
        for fname in wanted:
            remote_path = _resolve_remote_path(repo_files, fname)
            if remote_path is None:
                print(f"[WARN] Could not locate {fname} in {repo_id}", file=sys.stderr)
                continue
            cached = Path(hf_hub_download(repo_id=repo_id, filename=remote_path))
            target = dest_dir / fname
            shutil.copy2(cached, target)
            size_mb = target.stat().st_size / (1024 * 1024)
            print(f"  -> {target.name} ({size_mb:.2f} MB)")

    return 0


def main() -> int:
    default_artifacts = Path(__file__).resolve().parents[1] / "artifacts"
    parser = argparse.ArgumentParser(description="Download large ONNX weights for AR-XAI PhishGuard.")
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=default_artifacts,
        help=f"Target artifacts directory (default: {default_artifacts})",
    )
    parser.add_argument("--force", action="store_true", help="Re-download existing files.")
    args = parser.parse_args()
    return fetch_all(args.artifacts_dir, force=args.force)


if __name__ == "__main__":
    raise SystemExit(main())
