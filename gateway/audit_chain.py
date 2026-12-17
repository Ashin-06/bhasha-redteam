"""Cryptographic SHA-256 Merkle audit tree for run-level transcript omission, injection, and tamper detection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _sha256_str(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _leaf_hash(filename: str, transcript_sha256: str) -> str:
    return _sha256_str(f"leaf:{filename}:{transcript_sha256}")


def _node_hash(left: str, right: str) -> str:
    return _sha256_str(f"node:{left}:{right}")


def _build_levels(leaf_hashes: list[str]) -> list[list[str]]:
    if not leaf_hashes:
        return [[_sha256_str("empty-merkle-tree")]]
    levels: list[list[str]] = [list(leaf_hashes)]
    current = list(leaf_hashes)
    while len(current) > 1:
        if len(current) % 2 == 1:
            current.append(current[-1])  # standard duplicate-last-leaf padding
        nxt = [_node_hash(current[i], current[i + 1]) for i in range(0, len(current), 2)]
        levels.append(nxt)
        current = nxt
    return levels


def build_merkle_tree(leaves: list[tuple[str, str]]) -> dict[str, Any]:
    """Build a deterministic binary SHA-256 Merkle tree over (filename, transcript_sha256) pairs."""
    sorted_leaves = sorted(leaves, key=lambda x: x[0])
    leaf_hashes = [_leaf_hash(fname, digest) for fname, digest in sorted_leaves]
    levels = _build_levels(leaf_hashes)
    return {
        "merkle_root": levels[-1][0],
        "leaf_count": len(sorted_leaves),
        "leaves": [{"filename": f, "transcript_sha256": d} for f, d in sorted_leaves],
    }


def generate_merkle_proof(leaves: list[tuple[str, str]], filename: str) -> list[dict[str, str]]:
    """Generate a Merkle inclusion proof (sibling hash path) for a given transcript filename."""
    sorted_leaves = sorted(leaves, key=lambda x: x[0])
    filenames = [f for f, _ in sorted_leaves]
    if filename not in filenames:
        return []
    idx = filenames.index(filename)
    leaf_hashes = [_leaf_hash(fname, digest) for fname, digest in sorted_leaves]
    levels = _build_levels(leaf_hashes)

    proof: list[dict[str, str]] = []
    pos = idx
    for level in levels[:-1]:
        padded = list(level)
        if len(padded) % 2 == 1:
            padded.append(padded[-1])
        if pos % 2 == 0:
            proof.append({"position": "right", "hash": padded[pos + 1]})
        else:
            proof.append({"position": "left", "hash": padded[pos - 1]})
        pos //= 2
    return proof


def verify_merkle_proof(
    filename: str,
    transcript_sha256: str,
    proof: list[dict[str, str]],
    merkle_root: str,
) -> bool:
    """Verify that (filename, transcript_sha256) is included under merkle_root."""
    current = _leaf_hash(filename, transcript_sha256)
    for step in proof:
        sibling = step.get("hash", "")
        pos = step.get("position")
        if pos == "right":
            current = _node_hash(current, sibling)
        elif pos == "left":
            current = _node_hash(sibling, current)
        else:
            return False
    return current == merkle_root


def write_run_manifest(run_id: str, results_dir: Path) -> dict[str, Any]:
    """Compute and persist merkle_manifest.json for all transcripts in a run."""
    t_dir = results_dir / "transcripts" / run_id
    run_dir = results_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    leaves: list[tuple[str, str]] = []
    if t_dir.exists():
        for fp in sorted(t_dir.glob("*.json")):
            data = json.loads(fp.read_text(encoding="utf-8"))
            leaves.append((fp.name, str(data.get("transcript_sha256", ""))))

    tree = build_merkle_tree(leaves)
    manifest = {"run_id": run_id, **tree}
    (run_dir / "merkle_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return manifest


def verify_run_merkle(run_id: str, results_dir: Path) -> dict[str, Any]:
    """Verify all transcripts against canonical SHA-256 AND the run's Merkle manifest (omission/injection check)."""
    from runner.harness import verify_transcript

    t_dir = results_dir / "transcripts" / run_id
    manifest_path = results_dir / "runs" / run_id / "merkle_manifest.json"
    files = sorted(t_dir.glob("*.json")) if t_dir.exists() else []

    verified = 0
    failures: list[dict[str, str]] = []
    actual_leaves: list[tuple[str, str]] = []
    for fp in files:
        ok, info = verify_transcript(fp)
        if ok:
            verified += 1
            actual_leaves.append((fp.name, info))
        else:
            failures.append({"filename": fp.name, "error": info})

    actual_tree = build_merkle_tree(actual_leaves)
    actual_root = actual_tree["merkle_root"]

    has_manifest = manifest_path.exists()
    missing_files: list[str] = []
    injected_files: list[str] = []
    expected_root = actual_root
    merkle_valid = len(files) > 0 and len(failures) == 0

    if has_manifest:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_root = str(manifest.get("merkle_root", ""))
        expected_names = {entry["filename"] for entry in manifest.get("leaves", [])}
        actual_names = {fp.name for fp in files}
        missing_files = sorted(expected_names - actual_names)
        injected_files = sorted(actual_names - expected_names)
        if missing_files:
            for mf in missing_files:
                failures.append({"filename": mf, "error": "Omitted/deleted from run directory"})
        if injected_files:
            for inf in injected_files:
                failures.append({"filename": inf, "error": "Injected/unexpected transcript not in manifest"})
        merkle_valid = (
            len(failures) == 0
            and not missing_files
            and not injected_files
            and actual_root == expected_root
        )

    return {
        "run_id": run_id,
        "total": len(files),
        "verified": verified,
        "failed": len(failures),
        "all_valid": len(files) > 0 and len(failures) == 0 and merkle_valid,
        "has_manifest": has_manifest,
        "merkle_valid": merkle_valid,
        "merkle_root": actual_root,
        "expected_merkle_root": expected_root,
        "missing_files": missing_files,
        "injected_files": injected_files,
        "failures": failures,
    }
