"""Exercise the installed CLI with generated local text and disposable keys."""
import argparse
import json
import os
import platform
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    scratch = Path('.agent-work/tmp')
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        root = Path(tmp)
        skill = root / 'example'
        skill.mkdir()
        source = skill / 'SKILL.md'
        source.write_text('---\nname: example\ndescription: Count words in user text.\n---\nCount words.\n', encoding='utf-8')
        report, manifest, signed = [root / name for name in ('report.json', 'manifest.json', 'signed.json')]
        private, public = root / 'private.pem', root / 'public.pem'

        def invoke(*arguments, expected=0):
            result = subprocess.run([sys.executable, '-m', 'mmskillgate', *map(str, arguments)],
                                    capture_output=True, text=True, timeout=60)
            if result.returncode != expected:
                raise RuntimeError(f'CLI returned {result.returncode}, expected {expected}: {result.stderr}')
            return result.returncode

        invoke('scan', skill, '-o', report, '--manifest-out', manifest)
        assert json.loads(report.read_text(encoding='utf-8'))['root_hash'] == json.loads(manifest.read_text(encoding='utf-8'))['root_hash']
        invoke('keygen', '--private-key', private, '--public-key', public)
        invoke('sign', '--manifest', manifest, '--private-key', private, '-o', signed)
        invoke('verify', skill, '--manifest', signed, '--public-key', public)
        if os.name == 'posix':
            assert stat.S_IMODE(private.stat().st_mode) == 0o600
        source.write_text(source.read_text(encoding='utf-8') + '\nChanged after signing.\n', encoding='utf-8')
        invoke('verify', skill, '--manifest', signed, '--public-key', public, expected=2)
        result = {'platform': platform.system(), 'python': platform.python_version(),
                  'scan_snapshot_binding': True, 'signed_verify': True, 'changed_content_blocked': True,
                  'disposable_keys_deleted_on_exit': True}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
