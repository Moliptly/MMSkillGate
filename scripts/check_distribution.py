"""Validate the public file policy and the contents of built distributions."""
from __future__ import annotations

import argparse
from email.parser import BytesParser
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import zipfile


class DistributionError(ValueError):
    pass


def public_files(root: Path) -> set[str]:
    policy = json.loads((root / 'release-files.json').read_text(encoding='utf-8'))
    selected = set()
    for pattern in policy['include']:
        matches = [p for p in root.glob(pattern) if p.is_file()]
        if not matches:
            raise DistributionError(f'Public pattern has no files: {pattern}')
        for path in matches:
            if path.is_symlink():
                raise DistributionError(f'Public file is a symlink: {path}')
            selected.add(path.relative_to(root).as_posix())
    return selected


def check_git(root: Path, allowed: set[str]) -> None:
    # Extracted sdists can live under a checkout; only inspect this root's Git.
    if not (root / '.git').exists():
        return
    result = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'],
                            check=True, capture_output=True)
    tracked = set(result.stdout.decode('utf-8').rstrip('\0').split('\0'))
    unexpected = tracked - allowed
    missing = allowed - tracked
    if unexpected or missing:
        raise DistributionError(f'Git/public policy mismatch: extra={sorted(unexpected)}, missing={sorted(missing)}')


def _safe_name(name: str) -> None:
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or '\\' in name:
        raise DistributionError(f'Unsafe archive path: {name}')


def _read_archive(path: Path) -> dict[str, bytes]:
    files = {}
    if path.name.endswith('.tar.gz'):
        with tarfile.open(path, 'r:gz') as archive:
            for member in archive.getmembers():
                _safe_name(member.name)
                if member.isdir():
                    continue
                if not member.isfile():
                    raise DistributionError(f'Non-regular archive entry: {member.name}')
                if member.name in files:
                    raise DistributionError(f'Duplicate entry: {member.name}')
                files[member.name] = archive.extractfile(member).read()
    else:
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                _safe_name(member.filename)
                if member.is_dir():
                    continue
                if (member.external_attr >> 16) & 0o170000 == 0o120000:
                    raise DistributionError(f'Symlink archive entry: {member.filename}')
                if member.filename in files:
                    raise DistributionError(f'Duplicate entry: {member.filename}')
                files[member.filename] = archive.read(member)
    return files


def check_secrets(files: dict[str, bytes]) -> None:
    patterns = [rb'gh[pousr]_[A-Za-z0-9]{30,}', rb'github_pat_[A-Za-z0-9_]{50,}',
                rb'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s+[A-Za-z0-9+/=]{40,}']
    for name, content in files.items():
        if any(re.search(pattern, content) for pattern in patterns):
            raise DistributionError(f'Possible credential material in {name}')


def check_archive(path: Path, root: Path, allowed: set[str], version: str) -> None:
    files = _read_archive(path)
    if not files:
        raise DistributionError(f'Empty archive: {path}')
    check_secrets(files)
    if path.suffix == '.whl':
        expected = {name.removeprefix('src/'): (root / name).read_bytes()
                    for name in allowed if name.startswith('src/')}
        metadata_prefix = f'mmskillgate-{version}.dist-info/'
        permitted_metadata = {metadata_prefix + p for p in
                              ['METADATA', 'WHEEL', 'entry_points.txt', 'top_level.txt', 'RECORD',
                               'licenses/LICENSE', 'licenses/NOTICE']}
        metadata_path = metadata_prefix + 'METADATA'
        if metadata_path not in files:
            raise DistributionError('Missing wheel METADATA')
        metadata = BytesParser().parsebytes(files[metadata_path])
        if metadata['Name'] != 'mmskillgate' or metadata['Version'] != version:
            raise DistributionError('Wheel name/version mismatch')
        for name in ('LICENSE', 'NOTICE'):
            expected[metadata_prefix + 'licenses/' + name] = (root / name).read_bytes()
        extra = set(files) - set(expected) - permitted_metadata
    else:
        prefixes = {name.split('/')[0] for name in files}
        if len(prefixes) != 1:
            raise DistributionError('Source archive must have one root directory')
        prefix = next(iter(prefixes)) + '/'
        files = {name[len(prefix):]: data for name, data in files.items()}
        expected = {name: (root / name).read_bytes() for name in allowed}
        generated = {'PKG-INFO', 'setup.cfg'} | {
            'src/mmskillgate.egg-info/' + p for p in
            ['PKG-INFO', 'SOURCES.txt', 'dependency_links.txt', 'entry_points.txt',
             'requires.txt', 'top_level.txt']}
        extra = set(files) - set(expected) - generated
    missing = set(expected) - set(files)
    altered = {name for name in expected.keys() & files.keys() if expected[name] != files[name]}
    if extra or missing or altered:
        raise DistributionError(f'{path.name}: extra={sorted(extra)}, missing={sorted(missing)}, altered={sorted(altered)}')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--dist-dir', type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    allowed = public_files(root)
    check_secrets({name: (root / name).read_bytes() for name in allowed})
    check_git(root, allowed)
    # Python 3.10 compatibility: read this single, fixed metadata field without tomllib.
    version = re.search(r'^version = "([^"]+)"$', (root / 'pyproject.toml').read_text(), re.M).group(1)
    checked = []
    if args.dist_dir:
        paths = [args.dist_dir / f'mmskillgate-{version}-py3-none-any.whl',
                 args.dist_dir / f'mmskillgate-{version}.tar.gz']
        source_zip = args.dist_dir / f'MMSkillGate-{version}-source.zip'
        if source_zip.exists():
            paths.append(source_zip)
        for path in paths:
            check_archive(path, root, allowed, version)
            checked.append(path.name)
    print(json.dumps({'public_files': len(allowed), 'checked': checked}))


if __name__ == '__main__':
    main()
