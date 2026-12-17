"""Tamper-evident SHA-256 Merkle audit tree and optional HMAC-SHA256 authenticated evidence + external anchors."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _sha256_str(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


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


def resolve_signing_key(signing_key: bytes | str | None = None) -> bytes | None:
    """Resolve an out-of-band HMAC signing key from explicit argument or BHASHA_SIGNING_KEY env var."""
    if signing_key is not None:
        raw = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
        return raw if raw else None
    env_val = os.environ.get("BHASHA_SIGNING_KEY", "").strip()
    return env_val.encode("utf-8") if env_val else None


def sign_manifest(
    manifest: dict[str, Any],
    key: bytes,
    key_id: str = "env-hmac",
) -> dict[str, Any]:
    """Authenticate a Merkle manifest with an out-of-band HMAC-SHA256 signature."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    mac = hmac.new(key, _canonical_json(unsigned).encode("utf-8"), hashlib.sha256).hexdigest()
    signed = dict(unsigned)
    signed["signature"] = {
        "algorithm": "HMAC-SHA256",
        "key_id": key_id,
        "hmac_sha256": mac,
        "signed_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    return signed


def verify_manifest_signature(manifest: dict[str, Any], key: bytes) -> bool:
    """Verify the HMAC-SHA256 signature on a Merkle manifest using constant-time comparison."""
    sig_block = manifest.get("signature")
    if not isinstance(sig_block, dict):
        return False
    recorded_mac = str(sig_block.get("hmac_sha256", ""))
    if not recorded_mac or sig_block.get("algorithm") != "HMAC-SHA256":
        return False
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    expected_mac = hmac.new(key, _canonical_json(unsigned).encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_mac, recorded_mac)


def append_anchor(
    anchor_path: Path,
    run_id: str,
    merkle_root: str,
    signature_hex: str | None = None,
) -> dict[str, Any]:
    """Append an external trust anchor record OUTSIDE results/ to defeat local manifest recomputation."""
    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "run_id": run_id,
        "merkle_root": merkle_root,
        "signature_hmac_sha256": signature_hex,
        "anchored_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    with anchor_path.open("a", encoding="utf-8") as fh:
        fh.write(_canonical_json(record) + "\n")
    return record


def verify_anchor(anchor_path: Path, run_id: str, merkle_root: str) -> bool:
    """Check whether (run_id, merkle_root) exists in an external trust anchor JSONL log."""
    if not anchor_path.exists():
        return False
    for line in anchor_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("run_id") == run_id and rec.get("merkle_root") == merkle_root:
            return True
    return False


def write_run_manifest(
    run_id: str,
    results_dir: Path,
    signing_key: bytes | str | None = None,
    anchor_path: Path | None = None,
) -> dict[str, Any]:
    """Compute and persist merkle_manifest.json (and sign/anchor if external key or anchor path is supplied)."""
    t_dir = results_dir / "transcripts" / run_id
    run_dir = results_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    leaves: list[tuple[str, str]] = []
    if t_dir.exists():
        for fp in sorted(t_dir.glob("*.json")):
            data = json.loads(fp.read_text(encoding="utf-8"))
            leaves.append((fp.name, str(data.get("transcript_sha256", ""))))

    tree = build_merkle_tree(leaves)
    manifest: dict[str, Any] = {"run_id": run_id, **tree}

    key = resolve_signing_key(signing_key)
    sig_hex: str | None = None
    if key is not None:
        manifest = sign_manifest(manifest, key=key)
        sig_hex = manifest["signature"]["hmac_sha256"]

    (run_dir / "merkle_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    if anchor_path is not None:
        append_anchor(
            anchor_path=anchor_path,
            run_id=run_id,
            merkle_root=str(manifest["merkle_root"]),
            signature_hex=sig_hex,
        )

    return manifest


def verify_run_merkle(
    run_id: str,
    results_dir: Path,
    signing_key: bytes | str | None = None,
    anchor_path: Path | None = None,
    require_signature: bool = False,
) -> dict[str, Any]:
    """Verify transcripts, Merkle manifest integrity, optional HMAC-SHA256 signature, and external anchor."""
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

    signature_present = False
    signature_valid: bool | None = None
    anchor_verified: bool | None = None
    key = resolve_signing_key(signing_key)

    if has_manifest:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("Manifest JSON root must be an object")
        except (json.JSONDecodeError, OSError, ValueError) as exc:
            failures.append({"filename": "merkle_manifest.json", "error": f"Corrupt manifest: {exc}"})
            manifest = None

        if manifest is not None:
            expected_root = str(manifest.get("merkle_root", ""))
            manifest_leaves = [
                (str(entry["filename"]), str(entry["transcript_sha256"]))
                for entry in manifest.get("leaves", [])
                if isinstance(entry, dict) and "filename" in entry and "transcript_sha256" in entry
            ]
            if build_merkle_tree(manifest_leaves)["merkle_root"] != expected_root:
                failures.append(
                    {
                        "filename": "merkle_manifest.json",
                        "error": "Manifest merkle_root does not match its own leaves list",
                    }
                )

            expected_names = {entry[0] for entry in manifest_leaves}
            actual_names = {fp.name for fp in files}
            missing_files = sorted(expected_names - actual_names)
            injected_files = sorted(actual_names - expected_names)
            if missing_files:
                for mf in missing_files:
                    failures.append({"filename": mf, "error": "Omitted/deleted from run directory"})
            if injected_files:
                for inf in injected_files:
                    failures.append({"filename": inf, "error": "Injected/unexpected transcript not in manifest"})

            signature_present = isinstance(manifest.get("signature"), dict)
            if signature_present and key is not None:
                signature_valid = verify_manifest_signature(manifest, key)
                if not signature_valid:
                    failures.append(
                        {
                            "filename": "merkle_manifest.json",
                            "error": "HMAC-SHA256 manifest signature verification failed",
                        }
                    )

            if anchor_path is not None:
                anchor_verified = verify_anchor(anchor_path, run_id, expected_root)
                if not anchor_verified:
                    failures.append(
                        {
                            "filename": "merkle_manifest.json",
                            "error": f"Merkle root '{expected_root}' not found in external anchor '{anchor_path}'",
                        }
                    )

            if require_signature and (not signature_present or signature_valid is not True):
                failures.append(
                    {
                        "filename": "merkle_manifest.json",
                        "error": "HMAC-SHA256 signature required but missing or unverified",
                    }
                )

            merkle_valid = (
                len(failures) == 0
                and not missing_files
                and not injected_files
                and actual_root == expected_root
            )
    elif require_signature:
        failures.append(
            {
                "filename": "merkle_manifest.json",
                "error": "HMAC-SHA256 signature required but manifest is missing",
            }
        )
        merkle_valid = False

    all_valid = (
        len(files) > 0
        and len(failures) == 0
        and merkle_valid
        and (signature_valid is not False)
        and (anchor_verified is not False)
    )

    if not all_valid:
        integrity_level = "invalid"
    elif signature_present and signature_valid is True:
        integrity_level = "hmac_authenticated"
    elif signature_present and signature_valid is None:
        integrity_level = "signature_unverified"
    else:
        integrity_level = "tamper_evident_only"

    return {
        "run_id": run_id,
        "total": len(files),
        "verified": verified,
        "failed": len(failures),
        "all_valid": all_valid,
        "has_manifest": has_manifest,
        "merkle_valid": merkle_valid,
        "merkle_root": actual_root,
        "expected_merkle_root": expected_root,
        "signature_present": signature_present,
        "signature_valid": signature_valid,
        "anchor_verified": anchor_verified,
        "integrity_level": integrity_level,
        "missing_files": missing_files,
        "injected_files": injected_files,
        "failures": failures,
    }
