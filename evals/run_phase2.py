"""Real benchmark runner with immutable run directories and per-package raw reports."""
from __future__ import annotations
import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import sys
import mmskillgate
from datetime import datetime, timezone
from pathlib import Path
from mmskillgate.benchmark import load_mmskillrisk, run_mmskillrisk_profile
from mmskillgate.multimodal import OpenAICompatibleVLM, PROMPT_VERSION
from mmskillgate.scanner import ANALYSIS_PROFILES


def save(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo-root', required=True)
    p.add_argument('--output-dir', required=True)
    p.add_argument('--selection', help='Frozen JSON with sample_ids; omit for all 64 packages')
    p.add_argument('--profiles', nargs='+', choices=tuple(ANALYSIS_PROFILES), default=['rules','ocr','text-vlm','image-vlm','joint-vlm','full'])
    p.add_argument('--vlm', action='store_true', help='Authorize model requests containing package text and images')
    p.add_argument('--include-raw', action='store_true', help='Retain model replies for private request-level analysis')
    p.add_argument('--max-images', type=int, default=16)
    p.add_argument('--max-text-chars', type=int, default=30000)
    p.add_argument('--workers', type=int, default=4)
    args = p.parse_args()
    requests_model = any(x in {'text-vlm', 'image-vlm', 'joint-vlm', 'full'} for x in args.profiles)
    if requests_model and not args.vlm:
        p.error('VLM profiles require --vlm to authorize sending package text and images')
    destination = Path(args.output_dir)
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    samples, dataset = load_mmskillrisk(args.repo_root)
    ids = json.loads(Path(args.selection).read_text())['sample_ids'] if args.selection else [s.sample_id for s in samples]
    vlm = OpenAICompatibleVLM.from_env() if requests_model else None
    if requests_model and vlm is None:
        raise RuntimeError('Live VLM endpoint required')
    package_root = Path(mmskillgate.__file__).resolve().parent
    source = package_root.parent
    metadata = {'started_at':datetime.now(timezone.utc).isoformat(), 'python':sys.version,
        'platform':platform.platform(), 'command':sys.argv, 'dataset':dataset,
        'sample_ids':ids, 'prompt_version':PROMPT_VERSION, 'include_raw':args.include_raw,
        'model':getattr(vlm,'model',None), 'endpoint':getattr(vlm,'api_root',None),
        'max_images':args.max_images, 'max_text_chars':args.max_text_chars, 'workers':args.workers,
        'temperature':0, 'max_tokens':900,
        'mmskillgate_version':mmskillgate.__version__, 'imported_package_path':str(package_root),
        'source_sha256':{str(f.relative_to(source)):hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(package_root.rglob('*.py'))},
        'packages':{d.metadata['Name']:d.version for d in importlib.metadata.distributions()}}
    save(destination/'run_metadata.json',metadata)
    if vlm:
        save(destination/'vlm-probe.json',vlm.probe())
    runs = {}
    for profile in args.profiles:
        print('START',profile,flush=True)
        result = run_mmskillrisk_profile(args.repo_root,profile=profile,vlm=vlm,
            sample_ids=ids,output_dir=destination/'raw'/profile,
            max_images_for_vlm=args.max_images,max_text_chars=args.max_text_chars,workers=args.workers,
            include_raw=args.include_raw)
        save(destination/(profile+'.json'),result)
        runs[profile]=result
        print('DONE',profile,json.dumps(result['metrics']),flush=True)
    save(destination/'summary.json',{k:v['metrics'] for k,v in runs.items()})
    costs = {}
    for profile, result in runs.items():
        calls=[m for r in result['results'] for m in r['coverage'].get('vlm_request_metrics',[])]
        costs[profile]={'n_packages':len(result['results']),'successful_calls':len(calls),
            'elapsed_seconds':sum(r['elapsed_seconds'] for r in result['results']),
            'total_tokens':sum(m.get('total_tokens') or 0 for m in calls),
            'monetary_cost':None,'cost_note':'Local GPU inference; no monetary rate supplied. Failed calls are not included in successful-call tokens.'}
    save(destination/'cost.json',costs)
    metadata['finished_at']=datetime.now(timezone.utc).isoformat()
    save(destination/'run_metadata.json',metadata)

if __name__ == '__main__':
    main()
