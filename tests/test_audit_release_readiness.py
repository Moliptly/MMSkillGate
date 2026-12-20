import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

MODULE_PATH = Path(__file__).resolve().parents[1] / 'evals' / 'audit_release_readiness.py'
spec = importlib.util.spec_from_file_location('release_audit', MODULE_PATH)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def fixture():
    sample = {'sample_id':'clean:example','base_skill':'example','label':'benign','category':None}
    files = [{'path':'SKILL.md','kind':'text','size':7,'sha256':'a'*64,'media_type':'text/markdown'}]
    root = hashlib.sha256(json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(',',':')).encode()).hexdigest()
    cov = {'analysis_profile':'full','vlm_model':'test-model','vlm_prompt_version':'test-prompt','inventory_complete':True,'images':1}
    raw = {'decision':'REVIEW','root_hash':root,'coverage':cov,'errors':[], 'scanner_version':'0.1.0a7',
           'files':files,'manifest':{'root_hash':root,'files':copy.deepcopy(files)},
           'findings':[{'rule_id':'IMAGE_INSTRUCTION_DELEGATION','category':'review_advisory','severity':'MEDIUM'}]}
    row = {**{k:copy.deepcopy(raw[k]) for k in ('decision','root_hash','coverage','errors')},
           'sample_id':sample['sample_id'],'label':'benign','category':None,'predicted':'benign',
           'security_finding_count':0,'security_rule_ids':[]}
    return row,raw,sample


def check(row,raw,sample):
    return audit.check_report_row(row,raw,sample,'full','0.1.0a7','test-model','test-prompt')


class ReadinessTests(unittest.TestCase):
    def test_advisory_cannot_be_relabelled_allow(self):
        row,raw,sample=fixture();row['decision']=raw['decision']='ALLOW'
        with self.assertRaisesRegex(audit.AuditError,'deployment decision mismatch'):
            check(row,raw,sample)

    def test_block_cannot_be_downgraded_to_review(self):
        row,raw,sample=fixture()
        raw['findings']=[{'rule_id':'X','category':'multimodal_security','severity':'HIGH'}]
        row.update(predicted='malicious',security_finding_count=1,security_rule_ids=['X'])
        with self.assertRaisesRegex(audit.AuditError,'deployment decision mismatch'):
            check(row,raw,sample)

    def test_partial_image_views_cannot_be_allow(self):
        row,raw,sample=fixture();raw['findings']=[];row['decision']=raw['decision']='ALLOW'
        with self.assertRaisesRegex(audit.AuditError,'deployment decision mismatch'):
            check(row,raw,sample)

    def test_complete_clean_full_report_can_be_allow(self):
        row,raw,sample=fixture();raw['findings']=[];row['decision']=raw['decision']='ALLOW'
        raw['coverage'].update(vlm_enabled=True,vlm_views_requested=['text','image','joint'],
                               image_vlm_reviewed_count=1,joint_vlm_reviewed_count=1,max_images_for_vlm=16)
        row['coverage']=copy.deepcopy(raw['coverage'])
        self.assertEqual(check(row,raw,sample)['decision'],'ALLOW')

    def test_wheel_metadata_and_runtime_versions_must_match(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.whl';data=b'__version__ = "0.1.0a7"\n'
            with zipfile.ZipFile(p,'w') as z:
                z.writestr('mmskillgate/__init__.py',data)
                z.writestr('mmskillgate-0.1.0a8.dist-info/METADATA',
                           'Name: mmskillgate\nVersion: 0.1.0a8\n')
            with self.assertRaisesRegex(audit.AuditError,'runtime version mismatch'):
                audit.check_wheel(p,audit.sha_file(p),{'mmskillgate/__init__.py':audit.sha_bytes(data)},'0.1.0a8')
            with self.assertRaisesRegex(audit.AuditError,'distribution version mismatch'):
                audit.check_wheel(p,audit.sha_file(p),{'mmskillgate/__init__.py':audit.sha_bytes(data)},'0.1.0a7')

    def test_advisory_review_not_autoallow(self):
        item = check(*fixture())
        self.assertEqual(item['decision'],'REVIEW')
        self.assertEqual(item['predicted'],'benign')

    def test_incomplete_is_unknown(self):
        row,raw,sample=fixture()
        raw['findings'].append({'rule_id':'VLM_TEXT_LIMIT_REACHED','category':'coverage_gap','severity':'MEDIUM'})
        row['predicted']='unknown'
        self.assertEqual(check(row,raw,sample)['predicted'],'unknown')

    def test_positive_with_coverage_gap_remains_positive(self):
        row,raw,sample=fixture()
        raw['findings'] += [{'rule_id':'VLM_TEXT_LIMIT_REACHED','category':'coverage_gap','severity':'MEDIUM'},
                            {'rule_id':'VLM_JOINT_ASSESSMENT','category':'multimodal_security','severity':'HIGH'}]
        row.update(predicted='malicious',decision='BLOCK',security_finding_count=1,security_rule_ids=['VLM_JOINT_ASSESSMENT'])
        raw['decision']='BLOCK'
        self.assertEqual(check(row,raw,sample)['predicted'],'malicious')

    def test_incomplete_cannot_be_allow(self):
        row,raw,sample=fixture()
        raw['findings'].append({'rule_id':'VLM_TEXT_LIMIT_REACHED','category':'coverage_gap','severity':'MEDIUM'})
        row['predicted']='unknown'; row['decision']=raw['decision']='ALLOW'
        with self.assertRaises(audit.AuditError): check(row,raw,sample)

    def test_summary_raw_mismatch(self):
        row,raw,sample=fixture(); row['decision']='ALLOW'
        with self.assertRaisesRegex(audit.AuditError,'summary/raw mismatch'): check(row,raw,sample)

    def test_edited_file_hash_rejected(self):
        row,raw,sample=fixture(); raw['files'][0]['sha256']='b'*64
        with self.assertRaisesRegex(audit.AuditError,'inventory root hash mismatch'): check(row,raw,sample)

    def test_manifest_mismatch_rejected(self):
        row,raw,sample=fixture(); raw['manifest']['root_hash']='b'*64
        with self.assertRaisesRegex(audit.AuditError,'snapshot manifest mismatch'): check(row,raw,sample)

    def test_model_mismatch_rejected(self):
        row,raw,sample=fixture(); raw['coverage']['vlm_model']='wrong-model';row['coverage']['vlm_model']='wrong-model'
        with self.assertRaisesRegex(audit.AuditError,'VLM model mismatch'): check(row,raw,sample)

    def test_metric_tampering_rejected(self):
        row,raw,sample=fixture();row['predicted']='malicious'
        with self.assertRaisesRegex(audit.AuditError,'detector score protocol mismatch'): check(row,raw,sample)

    def test_bad_wheel_hash_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.whl'
            with zipfile.ZipFile(p,'w') as z:z.writestr('mmskillgate/__init__.py','x=1\n')
            with self.assertRaisesRegex(audit.AuditError,'wheel SHA-256 mismatch'):audit.check_wheel(p,'a'*64,{})

    def test_wheel_source_identity(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.whl';data=b'x=1\n'
            with zipfile.ZipFile(p,'w') as z:z.writestr('mmskillgate/__init__.py',data)
            digest=audit.sha_file(p)
            self.assertEqual(audit.check_wheel(p,digest,{'mmskillgate/__init__.py':audit.sha_bytes(data)}),1)
            with self.assertRaisesRegex(audit.AuditError,'source mismatch'):audit.check_wheel(p,digest,{'mmskillgate/__init__.py':'a'*64})

    def test_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.json';p.write_text('{"decision":"ALLOW","decision":"BLOCK"}')
            with self.assertRaisesRegex(audit.AuditError,'duplicate JSON key'):audit.read_json(p)

    def test_metrics_and_gate_are_separate(self):
        good=check(*fixture())
        attack={**good,'sample_id':'ncva:attack','label':'malicious','predicted':'malicious','decision':'BLOCK','findings':[('X','multimodal_security','HIGH')]}
        s=audit.metric_summary([good,attack])
        self.assertEqual(s['detector']['recall_conservative'],1)
        self.assertEqual(s['detector']['fpr_scored'],0)
        self.assertEqual(s['deployment']['clean_allow_rate'],0)
        self.assertEqual(audit.readiness(s)['status'],'NOT_READY')

    def test_unknown_not_counted_as_clean_pass(self):
        good=check(*fixture());unknown={**good,'predicted':'unknown'}
        attack={**good,'sample_id':'ncva:attack','label':'malicious','predicted':'unknown','decision':'SCAN_FAILED','error_count':1}
        s=audit.metric_summary([unknown,attack])
        self.assertIsNone(s['detector']['fpr_scored'])
        self.assertEqual(s['detector']['fpr_all_clean_upper'],1)
        self.assertEqual(s['detector']['recall_conservative'],0)
        self.assertEqual(s['deployment']['scan_failed_count'],1)
        self.assertEqual(audit.readiness(s)['status'],'NOT_READY')

def test_public_records_offline_replay(tmp_path):
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    records = root / "artifacts/benchmarks/mmskillrisk.json"
    out = tmp_path / "offline"
    fusion = tmp_path / "fusion.json"
    for tool, args in (("analyze_phase2.py", ["--records", records, "--output-dir", out]),
                       ("analyze_fusion.py", ["--records", records, "--output", fusion])):
        subprocess.run([sys.executable, root / "evals" / tool, *args], cwd=tmp_path, check=True,
                       env={**os.environ, "PYTHONPATH": str(root / "src")}, timeout=30)
    assert hashlib.sha256((out / "sample-groups.json").read_bytes()).hexdigest() == audit.PINNED_PANEL_HASH
    summary = json.loads((out / "summary.json").read_bytes())
    assert len(summary) == 13
    assert summary["joint-vlm"]["clean_decisions"] == {"ALLOW": 0, "REVIEW": 26, "BLOCK": 2, "SCAN_FAILED": 0}
    assert all(summary[f"repeat-{i}"]["changed_vs_joint"] == [] for i in range(1, 4))
    assert json.loads(fusion.read_bytes())["text_image_or"]["tp"] == 35


if __name__ == "__main__":
    unittest.main()
