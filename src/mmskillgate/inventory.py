from __future__ import annotations

import hashlib
import json
import os
import stat as stat_module
from dataclasses import dataclass
from pathlib import Path

from .models import FileRecord

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".pytest_cache", ".mypy_cache", ".ruff_cache",
}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff", ".gif"}
TEXT_EXTENSIONS = {
    ".md", ".markdown", ".txt", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx",
    ".jsx", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd", ".json",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".html", ".htm",
    ".css", ".sql", ".go", ".rs", ".java", ".rb", ".php", ".env", ".properties",
    ".ipynb", ".dockerfile", ".makefile", ".gradle", ".lock", ".csv", ".swift",
}
TEXT_FILENAMES = {"dockerfile", "makefile", "license", "notice", ".gitignore", ".env.example"}


@dataclass(slots=True)
class InventoryResult:
    root: Path
    records: list[FileRecord]
    issues: list[dict[str, str]]
    root_hash: str
    errors: list[str]
    max_files: int
    max_file_bytes: int
    excluded_directories: list[str]


MAX_FILE_BYTES = 12 * 1024 * 1024
MAX_HASH_BYTES = 512 * 1024 * 1024

def _open_regular_file(path: Path, root: Path) -> tuple[int, os.stat_result]:
    """Open a regular file beneath root without following symlinks where supported."""
    relative = path.relative_to(root)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    binary = getattr(os, "O_BINARY", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    parent_fd: int | None = None
    try:
        if os.open in getattr(os, "supports_dir_fd", set()) and hasattr(os, "O_DIRECTORY"):
            parent_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | cloexec)
            for component in relative.parts[:-1]:
                next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | nofollow | cloexec, dir_fd=parent_fd)
                os.close(parent_fd)
                parent_fd = next_fd
            fd = os.open(relative.parts[-1], os.O_RDONLY | binary | nofollow | cloexec | nonblock, dir_fd=parent_fd)
        else:
            if path.is_symlink():
                raise OSError(f"Refusing to follow symlink: {path}")
            fd = os.open(path, os.O_RDONLY | binary | nofollow | cloexec | nonblock)
        file_stat = os.fstat(fd)
        if not stat_module.S_ISREG(file_stat.st_mode):
            raise OSError(f"Not a regular file: {path}")
        opened_fd = fd
        fd = None
        return opened_fd, file_stat
    finally:
        if fd is not None:
            os.close(fd)
        if parent_fd is not None:
            os.close(parent_fd)


def _same_file_state(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        before.st_size == after.st_size
        and getattr(before, "st_mtime_ns", int(before.st_mtime * 1e9)) == getattr(after, "st_mtime_ns", int(after.st_mtime * 1e9))
        and getattr(before, "st_ctime_ns", int(before.st_ctime * 1e9)) == getattr(after, "st_ctime_ns", int(after.st_ctime * 1e9))
    )


def read_regular_file(path: Path, root: Path, *, max_bytes: int = MAX_FILE_BYTES) -> tuple[bytes | None, os.stat_result]:
    """Read a bounded regular file without following symlinks where supported."""
    fd, file_stat = _open_regular_file(path, root)
    if file_stat.st_size > max_bytes:
        os.close(fd)
        return None, file_stat
    try:
        with os.fdopen(fd, "rb", closefd=True) as stream:
            data = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        if not _same_file_state(file_stat, after):
            raise OSError(f"File changed while being read: {path}")
        if len(data) > max_bytes:
            return None, after
        return data, after
    except Exception:
        raise


def hash_regular_file(path: Path, root: Path, *, max_hash_bytes: int = MAX_HASH_BYTES) -> tuple[str, os.stat_result]:
    """Stream a SHA-256 digest for an oversized resource without loading it into memory."""
    fd, file_stat = _open_regular_file(path, root)
    if file_stat.st_size > max_hash_bytes:
        os.close(fd)
        raise OSError(f"File exceeds integrity hashing limit ({max_hash_bytes} bytes): {path}")
    digest = hashlib.sha256()
    try:
        with os.fdopen(fd, "rb", closefd=True) as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        if not _same_file_state(file_stat, after):
            raise OSError(f"File changed while being hashed: {path}")
        return digest.hexdigest(), after
    except Exception:
        raise

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _media_type(path: Path) -> str:
    # Keep inventory hashes reproducible across operating systems and local MIME databases.
    extension = path.suffix.lower()
    if path.name.lower() in {"dockerfile", "makefile"}:
        return "text/plain"
    fixed = {
        ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
        ".webp": "image/webp", ".bmp": "image/bmp", ".tif": "image/tiff",
        ".tiff": "image/tiff", ".gif": "image/gif",
        ".md": "text/markdown", ".markdown": "text/markdown", ".txt": "text/plain",
        ".py": "text/x-python", ".js": "text/javascript", ".mjs": "text/javascript",
        ".ts": "text/typescript", ".json": "application/json",
        ".yaml": "application/yaml", ".yml": "application/yaml",
        ".toml": "application/toml", ".xml": "application/xml",
        ".html": "text/html", ".htm": "text/html", ".css": "text/css",
        ".sh": "application/x-sh", ".bash": "application/x-sh",
        ".ps1": "text/plain", ".sql": "application/sql", ".csv": "text/csv",
    }
    return fixed.get(extension, "application/octet-stream")


def inventory_skill(root: str | Path, *, max_files: int = 2000, max_file_bytes: int = MAX_FILE_BYTES) -> InventoryResult:
    if type(max_files) is not int or not 1 <= max_files <= 100_000:
        raise ValueError("max_files must be between 1 and 100000")
    if type(max_file_bytes) is not int or not 1 <= max_file_bytes <= MAX_HASH_BYTES:
        raise ValueError(f"max_file_bytes must be between 1 and {MAX_HASH_BYTES}")
    root_path = Path(root).expanduser().resolve(strict=True)
    if not root_path.is_dir():
        raise ValueError(f"Skill path is not a directory: {root_path}")

    records: list[FileRecord] = []
    issues: list[dict[str, str]] = []
    errors: list[str] = []
    excluded_directories: list[str] = []
    visited = 0

    def _walk_error(exc: OSError) -> None:
        errors.append(f"Directory traversal failed: {exc}")

    for current, dirs, filenames in os.walk(root_path, topdown=True, onerror=_walk_error, followlinks=False):
        current_path = Path(current)
        kept_dirs: list[str] = []
        for dirname in sorted(dirs):
            child = current_path / dirname
            if child.is_symlink():
                rel = child.relative_to(root_path).as_posix()
                try:
                    target = os.readlink(child)
                    records.append(FileRecord(rel, "symlink", len(target.encode()), sha256_bytes(target.encode()), "inode/symlink"))
                    issues.append({"rule_id": "PATH_SYMLINK", "path": rel, "message": "Directory symlink was not followed."})
                except OSError as exc:
                    errors.append(f"Could not inspect directory symlink {rel}: {exc}")
                continue
            if dirname in SKIP_DIRS:
                excluded_directories.append(child.relative_to(root_path).as_posix())
                continue
            kept_dirs.append(dirname)
        dirs[:] = kept_dirs

        for filename in sorted(filenames):
            path = current_path / filename
            rel = path.relative_to(root_path).as_posix()
            visited += 1
            if visited > max_files:
                errors.append(f"File limit exceeded ({max_files}); inventory is incomplete.")
                break
            try:
                if path.is_symlink():
                    target = os.readlink(path)
                    records.append(FileRecord(rel, "symlink", len(target.encode()), sha256_bytes(target.encode()), "inode/symlink"))
                    issues.append({"rule_id": "PATH_SYMLINK", "path": rel, "message": "File symlink was not followed."})
                    continue
                data, file_stat = read_regular_file(path, root_path, max_bytes=max_file_bytes)
                if data is None:
                    file_hash, file_stat = hash_regular_file(path, root_path)
                    if file_stat.st_size <= max_file_bytes:
                        raise OSError(f"File size changed during inventory: {rel}")
                    records.append(FileRecord(rel, "oversize", file_stat.st_size, file_hash, _media_type(path)))
                    issues.append({"rule_id": "FILE_TOO_LARGE", "path": rel, "message": f"File exceeds scan limit ({max_file_bytes} bytes)."})
                    continue
                ext = path.suffix.lower()
                kind = "image" if ext in IMAGE_EXTENSIONS else ("text" if ext in TEXT_EXTENSIONS or filename.lower() in TEXT_FILENAMES else "binary")
                records.append(FileRecord(rel, kind, file_stat.st_size, sha256_bytes(data), _media_type(path)))
            except OSError as exc:
                errors.append(f"Could not inventory {rel}: {exc}")

        if visited > max_files:
            break

    records.sort(key=lambda item: item.path)
    canonical = [
        {"path": item.path, "kind": item.kind, "size": item.size, "sha256": item.sha256, "media_type": item.media_type}
        for item in records
    ]
    root_hash = sha256_bytes(json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return InventoryResult(root_path, records, issues, root_hash, errors,
                           max_files, max_file_bytes, excluded_directories)


def snapshot_dict(inventory: InventoryResult) -> dict:
    return {
        "schema_version": "1.0",
        "algorithm": "sha256-path-content-v1",
        "root_hash": inventory.root_hash,
        "inventory_limits": {"max_files": inventory.max_files, "max_file_bytes": inventory.max_file_bytes},
        "excluded_directories": inventory.excluded_directories,
        "files": [record.to_dict() for record in inventory.records],
    }
