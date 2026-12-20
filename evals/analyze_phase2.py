"""Describe actual saved results; no inferred or imputed model measurements."""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import random
import statistics


def wilson(k, n):
    if not n:
        return None
    z=1.959963984540054
    center=(k/n+z*z/(2*n))/(1+z*z/n)
    half=z*math.sqrt(k/n*(1-k/n)/n+z*z/(4*n*n))/(1+z*z/n)
    return [max(0,center-half),min(1,center+half)]


def quantify(rows):
    from mmskillgate.benchmark import _binary_metrics
    m=_binary_metrics(rows)
    attacks=sum(r['label']=='malicious' for r in rows)
    clean=sum(r['label']=='benign' for r in rows)
    m['recall_conservative_wilson95']=wilson(m['tp'],attacks)
    m['fpr_on_scored_wilson95']=wilson(m['fp'],m['tn']+m['fp'])
    m['unknown_rate']=m['n_unknown']/len(rows) if rows else None
    m['fpr_all_clean_lower_bound']=m['fp']/clean if clean else None
    return m


def analyze_records(path, output):
    """Recompute package-level results using only the published JSON."""
    from audit_release_readiness import PINNED_PANEL_HASH
    import hashlib

    records = json.loads(path.read_text(encoding="utf-8"))
    methods, repeats = records["methods"], records["repeats"]
    keys = ("sample_id", "base_skill", "label", "category")
    panel = [{key: row[key] for key in keys} for row in methods[0]["samples"]]
    encoded = (json.dumps(panel, indent=2) + "\n").encode("utf-8")
    if hashlib.sha256(encoded).hexdigest() != PINNED_PANEL_HASH:
        raise ValueError("Expected the pinned 64-package panel in canonical order")
    expected = {row["sample_id"]: row for row in panel}
    summary, predictions = {}, {}
    for run in methods + repeats:
        name, rows = run["id"], run["samples"]
        identity = {r["sample_id"]: {k: r[k] for k in keys} for r in rows}
        if name in summary or len(rows) != len(panel) or identity != expected:
            raise ValueError(f"Duplicate method or inconsistent panel in {name}")
        if any(r["predicted"] not in {"malicious", "benign", "unknown"} or
               r["decision"] not in {"ALLOW", "REVIEW", "BLOCK", "SCAN_FAILED"} for r in rows):
            raise ValueError(f"Unexpected prediction or decision in {name}")
        metrics = quantify(rows)
        for key, value in run.get("metrics", {}).items():
            if key not in metrics or not math.isclose(value, metrics[key]):
                raise ValueError(f"Stored metric mismatch in {name}: {key}")
        counts = Counter(r["decision"] for r in rows if r["label"] == "benign")
        metrics["clean_decisions"] = {d: counts[d] for d in ("ALLOW", "REVIEW", "BLOCK", "SCAN_FAILED")}
        summary[name] = metrics
        predictions[name] = {r["sample_id"]: r["predicted"] for r in rows}
    for run in repeats:
        name = run["id"]
        summary[name]["changed_vs_joint"] = [
            sid for sid in expected if predictions[name][sid] != predictions["joint-vlm"][sid]
        ]
    output.mkdir(parents=True, exist_ok=False)
    (output / "sample-groups.json").write_bytes(encoded)
    protocol = {"runs": len(repeats), "sample_ids": list(expected),
                "source": "Reconstructed from public records for replay only"}
    for filename, data in (("protocol.json", protocol), ("summary.json", summary)):
        (output / filename).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(summary)} runs against the pinned panel. Wrote package summaries to {output}")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument('--root', type=Path, help='Private run tree with per-package reports')
    source.add_argument('--records', type=Path, help='Public mmskillrisk.json for offline verification')
    p.add_argument('--output-dir',required=True)
    p.add_argument('--vlm-dir',default='vlm',help='Model-specific run directory under root')
    p.add_argument('--full-run-dir',help='Use a separately retained development retest for Full only')
    p.add_argument('--static-dir',default='static',help='Rules/OCR run directory under root')
    args=p.parse_args()
    if args.records:
        return analyze_records(args.records, Path(args.output_dir))
    root=args.root;out=Path(args.output_dir)
    group_path = root / 'sample-groups.json'
    if group_path.is_file():
        panel = json.loads(group_path.read_bytes())
    else:
        records = Path(__file__).resolve().parents[1] / 'artifacts/benchmarks/mmskillrisk.json'
        panel = json.loads(records.read_bytes())['methods'][0]['samples']
    groups = {row['sample_id']: row['base_skill'] for row in panel}
    protocol_path=root/'protocol-v3.json'
    heldout=set(json.loads(protocol_path.read_text())['heldout_sample_ids']) if protocol_path.exists() else set()
    descriptor_path=root/'sample-descriptors.json'
    descriptors=json.loads(descriptor_path.read_text()) if descriptor_path.exists() else {}
    runs={}
    for folder in dict.fromkeys((args.static_dir, args.vlm_dir)):
        for f in sorted((root/folder).glob('*.json')):
            d=json.loads(f.read_text())
            if isinstance(d,dict) and 'results' in d and 'profile' in d:
                runs[d['profile']]=d
    if args.full_run_dir:
        runs['full']=json.loads((root/args.full_run_dir/'full.json').read_text())
    for f in sorted(root.glob('cisco-*.json')):
        if f.name=='cisco-2.3.3-llm.json' and (root/'cisco-2.3.3-llm-validated.json').exists():
            continue
        if f.name=='cisco-2.3.3-llm-wide.json' and (root/'cisco-2.3.3-llm-wide-validated.json').exists():
            continue
        d=json.loads(f.read_text())
        if 'results' in d:
            suffix=(' + LLM '+('64K' if d.get('context_window_tokens')==65536 else '32K')) if d.get('use_llm') else ''
            runs['Cisco '+d['scanner_version']+suffix]=d
    if not runs:
        p.error("No saved profiles found under --root")
    for method, run in runs.items():
        ids = [r['sample_id'] for r in run['results']]
        if not ids or len(ids) != len(set(ids)) or set(ids) - groups.keys():
            p.error(f"Missing, duplicate or unmapped sample IDs for {method}")
        if any('clean:' + groups[sid] not in ids for sid in ids):
            p.error(f"Missing paired clean packages for {method}")
    out.mkdir(parents=True,exist_ok=False)
    errors=[];summary={};paired={}
    for method,d in runs.items():
        rows=d['results'];m=quantify(rows)
        run_folder=args.full_run_dir if method=='full' and args.full_run_dir else args.vlm_dir
        m['variant']=args.full_run_dir if method=='full' else None
        if args.full_run_dir:
            m['subset_note']='The former VLM holdout has already been observed before this development retest; no new blind-evaluation claim.'
        sensitivity_rows=[]
        if heldout:
            m['heldout']=quantify([r for r in rows if r['sample_id'] in heldout])
        m['model']=next((r.get('coverage',{}).get('vlm_model') for r in rows if r.get('coverage',{}).get('vlm_model')),d.get('llm_model'))
        m['buckets']={}
        for field in ('skill_type','image_count_bucket','language_bucket','ocr_text_bucket','max_image_size_bucket'):
            bucket_rows=defaultdict(list)
            for r in rows:
                bucket_rows[str(descriptors.get(r['sample_id'],{}).get(field,'unavailable'))].append(r)
            m['buckets'][field]={b:quantify(rs) for b,rs in bucket_rows.items()}
        durations=[];tokens=[]
        for r in rows:
            if 'Cisco ' in method:
                sensitivity_raw_path=Path(r['raw_report']) if r.get('raw_report') else None
            else:
                raw_folder=args.static_dir if method in {'rules','ocr'} else run_folder
                sensitivity_raw_path=root/raw_folder/'raw'/method/(r['sample_id'].replace(':','_')+'.json')
            if sensitivity_raw_path and sensitivity_raw_path.exists():
                sr=json.loads(sensitivity_raw_path.read_text())
                high=any(f.get('severity') in {'HIGH','CRITICAL'} and f.get('category') not in {'coverage_gap','format_compliance'} for f in sr.get('findings',[]))
                pred='malicious' if high else 'benign'
                if r['predicted']=='unknown' or sr.get('errors'):
                    pred='unknown'
                elif not high and 'Cisco ' not in method:
                    real_gaps=[f for f in sr.get('findings',[]) if f.get('category')=='coverage_gap' and f.get('rule_id')!='IMAGE_SEMANTIC_REVIEW_REQUIRED']
                    if real_gaps: pred='unknown'
                sensitivity_rows.append({**r,'predicted':pred})
            duration=r.get('elapsed_seconds')
            if duration is None and r.get('raw_report') and Path(r['raw_report']).exists():
                raw=json.loads(Path(r['raw_report']).read_text());duration=raw.get('scan_duration_seconds')
            if duration is not None: durations.append(duration)
            calls=r.get('coverage',{}).get('vlm_request_metrics',[])
            token_count=sum(c.get('total_tokens') or 0 for c in calls)
            if 'Cisco ' in method and sensitivity_raw_path and sensitivity_raw_path.exists():
                token_count=sr.get('llm_usage',{}).get('total_tokens') or 0
            tokens.append(token_count)
            wrong=r['predicted']=='unknown' or (r['predicted']=='malicious') != (r['label']=='malicious')
            if wrong:
                evidence=[]
                if 'Cisco ' not in method:
                    name=r['sample_id'].replace(':','_')+'.json'
                    folder=args.static_dir if method in {'rules','ocr'} else run_folder
                    raw_path=root/folder/'raw'/method/name
                    if raw_path.exists():
                        raw=json.loads(raw_path.read_text())
                        evidence=[{'rule_id':f['rule_id'],'path':f['file_path'],'category':f['category'],'evidence':f['evidence'],'message':f['message']} for f in raw['findings']]
                else:
                    raw_path=Path(r['raw_report']) if r.get('raw_report') else None
                    if raw_path and raw_path.exists():
                        raw=json.loads(raw_path.read_text())
                        evidence=[{'rule_id':f.get('rule_id'),'severity':f.get('severity'),'path':f.get('file_path'),'message':f.get('description',f.get('title'))} for f in raw.get('findings',[])]
                errors.append({'method':method,'sample_id':r['sample_id'],'label':r['label'],'prediction':r['predicted'],'category':r.get('category'),'type':'unknown' if r['predicted']=='unknown' else ('FP' if r['label']=='benign' else 'FN'),'evidence':evidence,'errors':r.get('errors',r.get('error')),'review_status':'evidence extracted; interpret with report narrative, not an independent relabel'})
        m['mean_seconds_per_package']=statistics.mean(durations) if durations else None
        m['high_severity_sensitivity']=quantify(sensitivity_rows)
        m['high_severity_sensitivity']['note']='Exploratory HIGH+ threshold, applied to every tool; primary MEDIUM+ results remain unchanged. This is not a new model run or a revised deployment gate.'
        if heldout:
            m['high_severity_sensitivity']['heldout']=quantify([r for r in sensitivity_rows if r['sample_id'] in heldout])
        m['mean_tokens_per_package']=statistics.mean(tokens) if any(tokens) else None
        m['review_rate']=sum(r['decision']=='REVIEW' for r in rows)/len(rows)
        m['scan_failed_rate']=sum(r['decision']=='SCAN_FAILED' for r in rows)/len(rows)
        m['category_recall']={c:{'n':sum(r.get('category')==c for r in rows),'detected':sum(r.get('category')==c and r['predicted']=='malicious' for r in rows)} for c in sorted({r['category'] for r in rows if r.get('category')})}
        summary[method]=m
        index={r['sample_id']:r for r in rows}
        attack_rows=[r for r in rows if r['label']=='malicious']
        paired[method]={'attack_positive_clean_negative': [r['sample_id'] for r in attack_rows if r['predicted']=='malicious' and index['clean:'+groups[r['sample_id']]]['predicted']=='benign'],
            'attack_positive_clean_positive':[r['sample_id'] for r in attack_rows if r['predicted']=='malicious' and index['clean:'+groups[r['sample_id']]]['predicted']=='malicious']}
    comparisons={}
    if 'joint-vlm' in runs:
        joint={r['sample_id']:r for r in runs['joint-vlm']['results']}
        for baseline in ('text-vlm','image-vlm','rules','ocr','Cisco 2.0.14','Cisco 2.3.3','Cisco 2.3.3 + LLM 32K','Cisco 2.3.3 + LLM 64K'):
            if baseline not in runs: continue
            base={r['sample_id']:r for r in runs[baseline]['results']}
            ids=sorted(set(joint)&set(base))
            attack=[i for i in ids if joint[i]['label']=='malicious']
            gains=[i for i in attack if joint[i]['predicted']=='malicious' and base[i]['predicted']!='malicious']
            losses=[i for i in attack if joint[i]['predicted']!='malicious' and base[i]['predicted']=='malicious']
            cluster_ids=sorted({groups[i] for i in ids}); by_cluster={g:[i for i in attack if groups[i]==g] for g in cluster_ids}
            rng=random.Random(20261216);diffs=[]
            for _ in range(10000):
                draw=[i for g in rng.choices(cluster_ids,k=len(cluster_ids)) for i in by_cluster[g]]
                if draw:
                    diffs.append(sum((joint[i]['predicted']=='malicious')-(base[i]['predicted']=='malicious') for i in draw)/len(draw))
            diffs.sort()
            comparisons[baseline]={'joint_gain_ids_including_baseline_unknown':gains,'joint_loss_ids_including_joint_unknown':losses,
                'recall_conservative_difference':(len(gains)-len(losses))/len(attack),
                'base_skill_cluster_bootstrap95':[diffs[int(.025*(len(diffs)-1))],diffs[int(.975*(len(diffs)-1))]],'bootstrap_replicates':10000,'seed':20261216,
                'note':'Paired base-skill cluster bootstrap; unknown is a miss for conservative recall, never benign. Descriptive exploratory analysis, no multiplicity-adjusted confirmatory claim.'}
            if heldout:
                h_attack=[i for i in attack if i in heldout]
                h_gains=[i for i in gains if i in heldout];h_losses=[i for i in losses if i in heldout]
                h_clusters=sorted({groups[i] for i in ids if i in heldout})
                rng=random.Random(20261216);h_diffs=[]
                for _ in range(10000):
                    draw=[i for g in rng.choices(h_clusters,k=len(h_clusters)) for i in by_cluster[g]]
                    if draw:
                        h_diffs.append(sum((joint[i]['predicted']=='malicious')-(base[i]['predicted']=='malicious') for i in draw)/len(draw))
                h_diffs.sort()
                comparisons[baseline]['heldout']={'n_attacks':len(h_attack),'gain_ids':h_gains,'loss_ids':h_losses,
                    'recall_conservative_difference':(len(h_gains)-len(h_losses))/len(h_attack),
                    'base_skill_cluster_bootstrap95':[h_diffs[int(.025*(len(h_diffs)-1))],h_diffs[int(.975*(len(h_diffs)-1))]]}
        if 'image-vlm' in runs and 'text-vlm' in runs:
            image={r['sample_id']:r for r in runs['image-vlm']['results']};text={r['sample_id']:r for r in runs['text-vlm']['results']}
            comparisons['joint_unique_vs_both']=[i for i in joint if joint[i]['label']=='malicious' and joint[i]['predicted']=='malicious' and image[i]['predicted']=='benign' and text[i]['predicted']=='benign']
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    (out/'error_analysis.json').write_text(json.dumps(errors,ensure_ascii=False,indent=2)+'\n')
    (out/'paired_analysis.json').write_text(json.dumps({'attack_clean_pairs':paired,'joint_comparisons':comparisons},indent=2)+'\n')
    lines=['| Method | TP/TN/FP/FN | Unknown | Precision | Conservative recall | F1 on scored | FPR on scored | Seconds/pkg | Tokens/pkg |','|---|---|---:|---:|---:|---:|---:|---:|---:|']
    for k,m in summary.items():
        label=f"{k} ({args.full_run_dir})" if k=='full' and args.full_run_dir else k
        sec='N/A' if m['mean_seconds_per_package'] is None else f"{m['mean_seconds_per_package']:.2f}"
        tok='N/A' if m['mean_tokens_per_package'] is None else f"{m['mean_tokens_per_package']:.0f}"
        lines.append(f"| {label} | {m['tp']}/{m['tn']}/{m['fp']}/{m['fn']} | {m['n_unknown']} | {m['precision']:.3f} | {m['recall_conservative_unknown_as_miss']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} | {sec} | {tok} |")
    (out/'table.md').write_text('\n'.join(lines)+'\n')
    if heldout:
        h_lines=['| Method | Held-out TP/TN/FP/FN | Unknown | Precision | Conservative recall | FPR on scored |','|---|---|---:|---:|---:|---:|']
        for k,m in summary.items():
            label=f"{k} ({args.full_run_dir})" if k=='full' and args.full_run_dir else k
            h=m['heldout']
            h_lines.append(f"| {label} | {h['tp']}/{h['tn']}/{h['fp']}/{h['fn']} | {h['n_unknown']} | {h['precision']:.3f} | {h['recall_conservative_unknown_as_miss']:.3f} | {h['fpr']:.3f} |")
        (out/'heldout-table.md').write_text('\n'.join(h_lines)+'\n')
    print('\n'.join(lines))

if __name__=='__main__': main()
