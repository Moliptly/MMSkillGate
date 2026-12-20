from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .inventory import MAX_FILE_BYTES, inventory_skill, snapshot_dict


def _canonical_payload(manifest: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    return json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _load_crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError as exc:
        raise RuntimeError("Signing support requires the optional dependency: pip install mmskillgate[signing]") from exc
    return serialization, Ed25519PrivateKey, Ed25519PublicKey


def write_manifest(
    skill_dir: str | Path, output: str | Path, *, expected_root_hash: str | None = None,
    max_files: int = 2000, max_file_bytes: int = MAX_FILE_BYTES,
) -> dict[str, Any]:
    inventory = inventory_skill(skill_dir, max_files=max_files, max_file_bytes=max_file_bytes)
    if inventory.excluded_directories:
        raise RuntimeError("Cannot snapshot excluded directories. Use a clean export of the Skill.")
    if inventory.errors:
        raise RuntimeError("Cannot create an integrity snapshot from an incomplete inventory: " + "; ".join(inventory.errors))
    if expected_root_hash is not None and inventory.root_hash != expected_root_hash:
        raise RuntimeError("Skill content no longer matches the scanned package; snapshot refused. Rescan before signing.")
    payload = snapshot_dict(inventory)
    payload["skill_path_at_creation"] = str(inventory.root)
    payload["created_at"] = datetime.now(timezone.utc).isoformat()
    output_path = Path(output).expanduser().resolve()
    if output_path == inventory.root or inventory.root in output_path.parents:
        raise ValueError("Integrity snapshots must be stored outside the skill directory.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return payload


def generate_keypair(private_key_path: str | Path, public_key_path: str | Path, passphrase: str | None = None) -> dict[str, str]:
    serialization, Ed25519PrivateKey, _ = _load_crypto()
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    encryption = serialization.NoEncryption() if not passphrase else serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path = Path(private_key_path).expanduser().resolve()
    public_path = Path(public_key_path).expanduser().resolve()
    if private_path == public_path:
        raise ValueError("Private and public key paths must be different.")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    if private_path.exists() or public_path.exists():
        raise FileExistsError("Refusing to overwrite an existing signing key; choose new paths or move the old keys first.")
    private_created = False
    try:
        # Restrict permissions atomically at creation, before any private bytes exist.
        private_fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        private_created = True
        with os.fdopen(private_fd, "wb") as stream:
            stream.write(private_bytes)
        with public_path.open("xb") as stream:
            stream.write(public_bytes)
    except Exception:
        if private_created:
            try:
                private_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass
    raw_public = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"private_key": str(private_path), "public_key": str(public_path), "public_key_sha256": hashlib.sha256(raw_public).hexdigest()}


def sign_manifest(manifest_path: str | Path, private_key_path: str | Path, output: str | Path, passphrase: str | None = None) -> dict[str, Any]:
    serialization, Ed25519PrivateKey, _ = _load_crypto()
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    password = passphrase.encode("utf-8") if passphrase else None
    try:
        private_key = serialization.load_pem_private_key(Path(private_key_path).read_bytes(), password=password)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Could not load private key (check passphrase): {exc}") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("The supplied private key is not Ed25519.")
    public_key = private_key.public_key()
    raw_public = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    signature = private_key.sign(_canonical_payload(manifest))
    manifest["signature"] = {
        "algorithm": "Ed25519",
        "public_key_sha256": hashlib.sha256(raw_public).hexdigest(),
        "value_base64": base64.b64encode(signature).decode("ascii"),
    }
    output_path = Path(output).expanduser().resolve()
    skill_path_value = manifest.get("skill_path_at_creation")
    if isinstance(skill_path_value, str) and skill_path_value:
        skill_root = Path(skill_path_value).expanduser().resolve()
        if output_path == skill_root or skill_root in output_path.parents:
            raise ValueError("Signed manifests must be stored outside the skill directory.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return manifest


def verify_manifest(skill_dir: str | Path, manifest_path: str | Path, public_key_path: str | Path | None = None) -> dict[str, Any]:
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    # Older snapshots used the default limits and did not record this field.
    limits = manifest.get("inventory_limits", {"max_files": 2000, "max_file_bytes": MAX_FILE_BYTES})
    if not isinstance(limits, dict) or set(limits) != {"max_files", "max_file_bytes"}:
        raise ValueError("Invalid snapshot inventory_limits")
    current_inventory = inventory_skill(skill_dir, **limits)
    current = snapshot_dict(current_inventory)
    expected_files = {item["path"]: item for item in manifest.get("files", [])}
    current_files = {item["path"]: item for item in current.get("files", [])}
    added = sorted(set(current_files) - set(expected_files))
    removed = sorted(set(expected_files) - set(current_files))
    modified = sorted(
        path for path in set(current_files) & set(expected_files)
        if current_files[path] != expected_files[path]
    )
    integrity_matched = (
        not current_inventory.errors
        and not current_inventory.excluded_directories
        and not manifest.get("excluded_directories")
        and not (added or removed or modified)
        and current["root_hash"] == manifest.get("root_hash")
    )

    signature = manifest.get("signature")
    signature_verified: bool | None = None
    signature_error: str | None = None
    if public_key_path is not None:
        if not isinstance(signature, dict) or signature.get("algorithm") != "Ed25519":
            signature_verified = False
            signature_error = "A signed Ed25519 manifest is required when --public-key is supplied."
        else:
            serialization, _, Ed25519PublicKey = _load_crypto()
            try:
                public_key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
                if not isinstance(public_key, Ed25519PublicKey):
                    raise ValueError("The supplied public key is not Ed25519.")
                raw_public = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                fingerprint = hashlib.sha256(raw_public).hexdigest()
                if fingerprint != signature.get("public_key_sha256"):
                    raise ValueError("Public key fingerprint does not match the manifest signer.")
                public_key.verify(base64.b64decode(signature["value_base64"], validate=True), _canonical_payload(manifest))
                signature_verified = True
            except Exception as exc:
                signature_verified = False
                signature_error = f"Signature verification failed: {type(exc).__name__}: {exc}"
    elif signature:
        signature_verified = False
        signature_error = "Manifest is signed, but no trusted public key was supplied."

    signature_ok = signature_verified is not False
    matched = integrity_matched and signature_ok
    if not integrity_matched or not signature_ok:
        decision = "BLOCK"
    else:
        decision = "ALLOW"
    if signature_verified is None:
        warning = "Unsigned integrity snapshot: detects content changes only if the manifest is protected separately; it does not authenticate the publisher."
    elif signature_verified is False:
        warning = "Signature verification did not succeed. Treat this manifest as untrusted and do not activate the skill."
    else:
        warning = "Ed25519 signature verified against the supplied public key. Protect the private signing key and distribute the public key through a trusted channel."
    return {
        "decision": decision,
        "matched": matched,
        "integrity_matched": integrity_matched,
        "signature_verified": signature_verified,
        "signature_error": signature_error,
        "expected_root_hash": manifest.get("root_hash"),
        "current_root_hash": current["root_hash"],
        "added": added,
        "removed": removed,
        "modified": modified,
        "inventory_errors": current_inventory.errors,
        "excluded_directories": current_inventory.excluded_directories,
        "warning": warning,
    }
