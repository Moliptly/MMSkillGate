"""Public archive regressions: completeness, private data and source identity."""
import importlib.util
from pathlib import Path
import re
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('distribution', ROOT / 'scripts/check_distribution.py')
distribution = importlib.util.module_from_spec(spec)
spec.loader.exec_module(distribution)


@pytest.mark.parametrize('change', ['valid', 'private-file', 'missing-helper', 'altered-source'])
def test_source_archive_scope_and_completeness(tmp_path, change):
    allowed = distribution.public_files(ROOT)
    content = {name: (ROOT / name).read_bytes() for name in allowed}
    if change == 'private-file':
        content['.agent-work/secret.env'] = b'private configuration'
    elif change == 'missing-helper':
        del content['evals/audit_release_readiness.py']
    elif change == 'altered-source':
        content['src/mmskillgate/cli.py'] += b'\n# unexpected edit\n'
    path = tmp_path / 'source.zip'
    with zipfile.ZipFile(path, 'w') as archive:
        for name, data in content.items():
            archive.writestr('MMSkillGate/' + name, data)
    version = re.search(r'^version = "([^"]+)"$', (ROOT / 'pyproject.toml').read_text(), re.M).group(1)
    if change == 'valid':
        distribution.check_archive(path, ROOT, allowed, version)
    else:
        with pytest.raises(distribution.DistributionError):
            distribution.check_archive(path, ROOT, allowed, version)
