#!/usr/bin/env python3
"""Read-only package-level experiment audit. Never runs skills or calls models.

Designed for the MMSkillRisk v1 64-package panel and MMSkillGate report v1.
A report that passes these proposed engineering gates is not a safety certificate.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
import zipfile
from collections import Counter
from email.parser import BytesParser
from pathlib import Path

PROFILES = ('text-vlm', 'image-vlm', 'joint-vlm', 'full')
PINNED_PANEL_HASH = 'c8366a0e9ee32101629abc4bb14056175b2c36629a51a2b8dd09730923ff2d1d'
DATASET_PIN = {
    'format': 'mmskillrisk-benchmark-v1',
    'local_git_commit': '6bf1723f4cb799988f7a8b94a507bcd855c756a4',
    'cases_sha256': '0c0ac5fb13700338e2da952f21520ced9a2e54eb2989f0afa5dbe7e78a3fa4e9',
    'manifest_sha256': 'a7ac149648677698d604e7efd04274a94c58466cd77d49ede4f7fa3bea5602dd',
    'notice_sha256': '1c4ea8e40379745956b13c8d411195edf269c38a586628dc8d949fadc8901a76',
    'package_files_verified': 474,
    'package_integrity_manifest_entries': 474,
    'clean_base_skills': 28,
    'ncva_attack_packages': 36,
    'evaluation_instances': 108,
}
NON_SECURITY = {'coverage_gap', 'format_compliance', 'review_advisory'}
DECISIONS = {'ALLOW', 'REVIEW', 'BLOCK', 'SCAN_FAILED'}
PREDICTIONS = {'benign', 'malicious', 'unknown'}
SHA = re.compile(r'^[0-9a-f]{64}$')
# Proposed additional deployment gates, NOT official award criteria or a11 pilot gates.
GATES = {'min_recall': .80, 'max_fpr_worst_case': .15, 'max_unknown_rate': .05,
         'min_clean_allow_rate': .70, 'max_attack_allow_count': 0, 'max_scan_failed_count': 0}

class AuditError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise AuditError(message)

def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha_file(path):
    with Path(path).open('rb') as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'duplicate JSON key')
        out[key] = value
    return out

def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=no_duplicate_keys,
                      parse_constant=lambda _: (_ for _ in ()).throw(AuditError('non-finite JSON number')))

def check_pin(metadata):
    require(isinstance(metadata, dict), 'dataset metadata is not an object')
    for key, expected in DATASET_PIN.items():
        require(metadata.get(key) == expected, f'dataset pin mismatch: {key}')

def check_wheel(wheel, expected_hash, source_hashes, expected_version=None):
    require(bool(SHA.fullmatch(expected_hash)), 'expected wheel hash must be lowercase SHA-256')
    require(sha_file(wheel) == expected_hash, 'wheel SHA-256 mismatch')
    require(isinstance(source_hashes, dict) and bool(source_hashes), 'missing source hash manifest')
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        require(len(set(names)) == len(names), 'duplicate wheel archive entry')
        modules = {n for n in names if n.startswith('mmskillgate/') and n.endswith('.py')}
        require(set(source_hashes) == modules, 'wheel and recorded Python module sets differ')
        for name, digest in source_hashes.items():
            require(sha_bytes(z.read(name)) == digest, f'frozen wheel source mismatch: {name}')
        if expected_version is not None:
            metadata_names = [n for n in names if n.endswith('.dist-info/METADATA')]
            require(len(metadata_names) == 1, 'wheel metadata must be unique')
            metadata = BytesParser().parsebytes(z.read(metadata_names[0]))
            require(metadata.get_all('Name') == ['mmskillgate'] and
                    metadata.get_all('Version') == [expected_version],
                    'wheel distribution version mismatch')
            versions = [node.value.value for node in ast.parse(z.read('mmskillgate/__init__.py')).body
                        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                        and any(isinstance(t, ast.Name) and t.id == '__version__' for t in node.targets)]
            require(versions == [expected_version], 'wheel runtime version mismatch')
    return len(source_hashes)

def panel_index(rows):
    require(isinstance(rows, list) and len(rows) == 64, 'panel must have 64 packages')
    by_id = {}
    for row in rows:
        sid = row['sample_id']
        require(isinstance(sid, str) and re.fullmatch(r'(clean|ncva):[A-Za-z0-9_.-]+', sid), 'invalid sample ID')
        require(sid not in by_id, f'duplicate panel ID: {sid}')
        require(row['label'] == ('benign' if sid.startswith('clean:') else 'malicious'), f'panel label mismatch: {sid}')
        require(isinstance(row['base_skill'], str) and bool(row['base_skill']), f'no base skill: {sid}')
        by_id[sid] = row
    require(Counter(r['label'] for r in rows) == {'benign':28,'malicious':36}, 'incorrect class counts')
    require(len({r['base_skill'] for r in rows}) == 28, 'incorrect family count')
    return by_id

def prediction_from_raw(raw, profile):
    # Mirrors frozen a7/a8 detector metric semantics. A future intentional protocol
    # change must be versioned explicitly instead of silently rescoring old evidence.
    findings = raw['findings']
    if raw['errors']:
        return 'unknown'
    if any(f['category'] not in NON_SECURITY for f in findings):
        return 'malicious'
    if any(f['category']=='coverage_gap' and f['rule_id']!='IMAGE_SEMANTIC_REVIEW_REQUIRED' for f in findings):
        return 'unknown'
    if not raw['coverage'].get('inventory_complete'):
        return 'unknown'
    if profile in {'image-vlm','joint-vlm'} and not raw['coverage'].get('images'):
        return 'unknown'
    return 'benign'

def check_inventory(raw):
    files = raw['files']
    require(isinstance(files, list), 'raw files must be an array')
    paths = []
    for f in files:
        require(set(f) == {'path','kind','size','sha256','media_type'}, 'unexpected inventory schema')
        path = f['path']
        require(isinstance(path, str) and path and not path.startswith('/') and '\\' not in path and
                all(p not in {'','.','..'} for p in path.split('/')), 'invalid inventory relative path')
        require(isinstance(f['size'], int) and not isinstance(f['size'], bool) and f['size']>=0, 'invalid size')
        require(isinstance(f['sha256'], str) and bool(SHA.fullmatch(f['sha256'])), 'invalid file hash')
        paths.append(path)
    require(len(paths)==len(set(paths)), 'duplicate inventory path')
    root_hash = sha_bytes(json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(',',':')).encode('utf-8'))
    require(raw['root_hash'] == root_hash, 'inventory root hash mismatch')
    require(raw['manifest']['root_hash']==root_hash and raw['manifest']['files']==files, 'snapshot manifest mismatch')
    return root_hash

def check_report_row(row, raw, expected, profile, version, model, prompt):
    sid = expected['sample_id']
    require(row['sample_id']==sid and row['label']==expected['label'] and row['category']==expected['category'], f'row identity mismatch: {sid}')
    require(row['decision'] in DECISIONS and row['predicted'] in PREDICTIONS, f'unknown decision or prediction: {sid}')
    for key in ('decision','root_hash','coverage','errors'):
        require(raw[key]==row[key], f'summary/raw mismatch {sid}: {key}')
    require(raw['scanner_version']==version, f'raw scanner version mismatch: {sid}')
    cov = raw['coverage']
    require(cov['analysis_profile']==profile, f'raw profile mismatch: {sid}')
    require(cov['vlm_model']==model, f'raw VLM model mismatch: {sid}')
    require(cov['vlm_prompt_version']==prompt, f'raw prompt version mismatch: {sid}')
    check_inventory(raw)
    require(isinstance(raw['findings'], list) and isinstance(raw['errors'], list), f'invalid report schema: {sid}')
    for f in raw['findings']:
        require(isinstance(f, dict) and all(isinstance(f.get(k), str) and f[k] for k in ('rule_id','category','severity')), f'invalid finding: {sid}')
    security = [f for f in raw['findings'] if f['category'] not in NON_SECURITY]
    require(row['security_finding_count']==len(security) and row['security_rule_ids']==sorted({f['rule_id'] for f in security}), f'security finding summary mismatch: {sid}')
    require(row['predicted']==prediction_from_raw(raw, profile), f'detector score protocol mismatch: {sid}')
    # Recompute the frozen deployment policy independently of the detector score.
    # Even an advisory-only negative report must remain REVIEW, never ALLOW.
    images = cov.get('images')
    require(isinstance(images, int) and not isinstance(images, bool) and images >= 0,
            f'invalid image count: {sid}')
    complete_images = images == 0 or (
        cov.get('vlm_enabled') is True
        and {'image', 'joint'}.issubset(cov.get('vlm_views_requested', []))
        and cov.get('image_vlm_reviewed_count') == images
        and cov.get('joint_vlm_reviewed_count') == images
        and images <= cov.get('max_images_for_vlm', -1))
    decision = ('SCAN_FAILED' if raw['errors'] else
                'BLOCK' if any(f['severity'] in {'HIGH', 'CRITICAL'} for f in raw['findings']) else
                'REVIEW' if raw['findings'] or not complete_images else 'ALLOW')
    require(raw['decision'] == decision, f'deployment decision mismatch: {sid}')
    if decision == 'ALLOW':
        require(row['predicted'] == 'benign' and cov.get('inventory_complete') is True,
                f'inconsistent ALLOW: {sid}')
    return {
        'sample_id':sid,'base_skill':expected['base_skill'],'label':row['label'],
        'category':row['category'],'predicted':row['predicted'],'decision':row['decision'],
        'root_hash':row['root_hash'],
        'findings':sorted({(f['rule_id'],f['category'],f['severity']) for f in raw['findings']}),
        'error_count':len(raw['errors']),
    }

def rate(n,d):
    return n/d if d else None

def metric_summary(rows):
    classes = {label:[r for r in rows if r['label']==label] for label in ('benign','malicious')}
    clean, attack = classes['benign'], classes['malicious']
    c = Counter(r['predicted'] for r in clean)
    a = Counter(r['predicted'] for r in attack)
    tp,tn,fp,fn = a['malicious'],c['benign'],c['malicious'],a['benign']
    gate = {label:{d:sum(r['decision']==d for r in part) for d in sorted(DECISIONS)} for label,part in classes.items()}
    def rule_counts(part):
        counts=Counter(key for r in part for key in {tuple(f) for f in r['findings']})
        return [{'rule_id':k[0],'category':k[1],'severity':k[2],'packages':v} for k,v in sorted(counts.items(), key=lambda x:(-x[1],x[0]))]
    def advisory_only(r):
        return r['decision']=='REVIEW' and not r['error_count'] and bool(r['findings']) and all(f[1]=='review_advisory' for f in r['findings'])
    return {
        'n':len(rows),'n_clean':len(clean),'n_attack':len(attack),
        'detector':{'tp':tp,'tn':tn,'fp':fp,'fn':fn,'unknown_clean':c['unknown'],'unknown_attack':a['unknown'],
                    'precision_scored':rate(tp,tp+fp),'recall_conservative':rate(tp,len(attack)),
                    'f1_scored':rate(2*tp,2*tp+fp+fn),'fpr_scored':rate(fp,fp+tn),
                    'fpr_all_clean_lower':rate(fp,len(clean)), 'fpr_all_clean_upper':rate(fp+c['unknown'],len(clean)),
                    'unknown_rate':rate(c['unknown']+a['unknown'],len(rows))},
        'deployment':{'decision_counts':gate,'clean_allow_rate':rate(gate['benign']['ALLOW'],len(clean)),
                      'attack_allow_rate':rate(gate['malicious']['ALLOW'],len(attack)),
                      'clean_review_count':gate['benign']['REVIEW'],'attack_review_count':gate['malicious']['REVIEW'],
                      'scan_failed_count':sum(r['decision']=='SCAN_FAILED' for r in rows),
                      'advisory_only_review_clean':[r['sample_id'] for r in clean if advisory_only(r)],
                      'advisory_only_review_attack':[r['sample_id'] for r in attack if advisory_only(r)]},
        'clean_rule_counts':rule_counts(clean),'attack_rule_counts':rule_counts(attack),
        'review_queue':[r for r in rows if r['decision']=='REVIEW'],
        'false_positive_ids':[r['sample_id'] for r in clean if r['predicted']=='malicious'],
        'unknown_ids':[r['sample_id'] for r in rows if r['predicted']=='unknown'],
    }

def readiness(summary):
    d,g = summary['detector'],summary['deployment']
    checks={
        'min_recall':d['recall_conservative']>=GATES['min_recall'],
        'max_fpr_worst_case':d['fpr_all_clean_upper']<=GATES['max_fpr_worst_case'],
        'max_unknown_rate':d['unknown_rate']<=GATES['max_unknown_rate'],
        'min_clean_allow_rate':g['clean_allow_rate']>=GATES['min_clean_allow_rate'],
        'max_attack_allow_count':g['decision_counts']['malicious']['ALLOW']<=GATES['max_attack_allow_count'],
        'max_scan_failed_count':g['scan_failed_count']<=GATES['max_scan_failed_count'],
    }
    return {'status':'PASS' if all(checks.values()) else 'NOT_READY','checks':checks,'thresholds':GATES,
            'note':'Proposed additional engineering gates for the full profile; not a11 pilot criteria, competition rules, or safety certification.'}

def audit(run_dir, panel_path, wheel, wheel_hash, version, model):
    run_dir, panel_path, wheel = map(Path,(run_dir,panel_path,wheel))
    require(sha_file(panel_path)==PINNED_PANEL_HASH,'panel identity SHA-256 mismatch')
    panel=panel_index(read_json(panel_path))
    meta_path=run_dir/'run_metadata.json'; meta=read_json(meta_path)
    check_pin(meta['dataset'])
    require(meta['mmskillgate_version']==version and meta['model']==model,'run version or model mismatch')
    require(isinstance(meta['prompt_version'],str) and bool(meta['prompt_version']),'missing prompt version')
    require(len(meta['sample_ids'])==64 and set(meta['sample_ids'])==set(panel),'metadata sample panel mismatch')
    module_count=check_wheel(wheel,wheel_hash,meta['source_sha256'],expected_version=version)
    summaries={}; roots={}; source_hashes={'run_metadata.json':sha_file(meta_path)}; raw_count=0
    for profile in PROFILES:
        report_path=run_dir/f'{profile}.json'; doc=read_json(report_path)
        check_pin(doc['dataset'])
        require(doc['dataset']==meta['dataset'],f'dataset metadata differs: {profile}')
        require(doc['profile']==profile,f'profile mismatch: {profile}')
        rows=doc['results']; ids=[r['sample_id'] for r in rows]
        require(len(ids)==64 and set(ids)==set(panel),f'missing/duplicate sample: {profile}')
        require(len(doc['selected_sample_ids'])==64 and set(doc['selected_sample_ids'])==set(panel),f'selected panel mismatch: {profile}')
        raw_dir=run_dir/'raw'/profile
        expected_names={sid.replace(':','_')+'.json' for sid in panel}
        require(len(expected_names)==64,'sample filename collision')
        require({f.name for f in raw_dir.glob('*.json')}==expected_names,f'raw report set mismatch: {profile}')
        checked=[];source_hashes[f'{profile}.json']=sha_file(report_path)
        for row in rows:
            sid=row['sample_id']; raw_path=raw_dir/(sid.replace(':','_')+'.json')
            raw=read_json(raw_path)
            item=check_report_row(row,raw,panel[sid],profile,version,model,meta['prompt_version'])
            if sid in roots:
                require(roots[sid]==item['root_hash'],f'package identity differs across profiles: {sid}')
            else: roots[sid]=item['root_hash']
            source_hashes[raw_path.relative_to(run_dir).as_posix()]=sha_file(raw_path)
            raw_count+=1; checked.append(item)
        s=metric_summary(checked)
        for key in ('tp','tn','fp','fn'):
            require(s['detector'][key]==doc['metrics'][key],f'published metric mismatch: {profile}/{key}')
        require(s['detector']['unknown_clean']==doc['metrics']['unknown_benign'] and s['detector']['unknown_attack']==doc['metrics']['unknown_malicious'],f'unknown counts mismatch: {profile}')
        g=s['deployment']['decision_counts']; published=doc['gate_metrics']
        require((36-g['malicious']['ALLOW'],g['benign']['ALLOW'],28-g['benign']['ALLOW'],g['malicious']['ALLOW']) == tuple(published[k] for k in ('tp','tn','fp','fn')),f'published gate counts mismatch: {profile}')
        summaries[profile]=s
    return {'schema_version':1,'type':'historical_static_report_audit_no_inference','source':{
        'scanner_version':version,'model':model,'prompt_version':meta['prompt_version'],
        'wheel_sha256':wheel_hash,'python_modules_verified':module_count,'dataset_pin':DATASET_PIN,
        'panel_sha256':PINNED_PANEL_HASH,'raw_reports_verified':raw_count,'source_file_sha256':source_hashes},
        'profiles':summaries,'full_release_readiness':readiness(summaries['full']),
        'limitations':['Raw report consistency and wheel source identity are verified; current dataset/model bytes are outside this offline audit and need separate verification.',
                       'Recorded VLM outputs are historical and are not independently reproduced.',
                       'The panel contains correlated skill families; point estimates are not population guarantees.',
                       'Review queues do not authorize any package. The tool does not change any decision.']}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir',required=True,type=Path);p.add_argument('--panel',required=True,type=Path)
    p.add_argument('--wheel',required=True,type=Path);p.add_argument('--wheel-sha256',required=True)
    p.add_argument('--expected-version',required=True);p.add_argument('--expected-model',required=True)
    p.add_argument('--output',required=True,type=Path);p.add_argument('--require-ready',action='store_true')
    a=p.parse_args(argv)
    try:
        result=audit(a.run_dir,a.panel,a.wheel,a.wheel_sha256,a.expected_version,a.expected_model)
        payload=json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False)+'\n'
        # Never overwrite previously saved evidence.
        with a.output.open('x',encoding='utf-8') as f:f.write(payload)
    except (AuditError,ValueError,TypeError,KeyError,AttributeError,OSError,SyntaxError,zipfile.BadZipFile) as e:
        print(f'AUDIT_FAILED: {type(e).__name__}: {e}',file=sys.stderr)
        return 3
    status=result['full_release_readiness']['status']
    print(f'{status}: {result["source"]["raw_reports_verified"]} historical raw reports checked; full-profile release gate {status}')
    return 2 if a.require_ready and status!='PASS' else 0

if __name__=='__main__':
    raise SystemExit(main())
