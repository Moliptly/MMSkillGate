"""Summarize every predeclared repeat; do not pool correlated packages as new data."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path('artifacts/phase3-repeat'))
    parser.add_argument('--baseline', type=Path, default=Path('artifacts/phase2/vlm-dense/joint-vlm.json'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    protocol = read(args.root / 'protocol.json')
    expected = set(protocol['sample_ids'])
    if len(expected) != 64 or len(protocol['sample_ids']) != 64 or type(protocol['runs']) is not int or protocol['runs'] < 1:
        parser.error('Expected 64 distinct package IDs and at least one repeat')
    paths = [args.baseline] + [args.root / f'run-{i}' / 'joint-vlm.json'
                              for i in range(1, protocol['runs'] + 1)]
    runs, inputs, calls = {}, {}, {}
    for i, path in enumerate(paths):
        data = read(path)
        rows = {r['sample_id']: r for r in data['results']}
        if len(data['results']) != 64 or set(rows) != expected:
            raise ValueError(f'incomplete or duplicate panel: {path}')
        labels = [r['label'] for r in rows.values()]
        if labels.count('benign') != 28 or labels.count('malicious') != 36:
            parser.error(f'Unexpected class totals in {path}')
        name = 'original' if i == 0 else f'run-{i}'
        inputs[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        runs[name] = rows
        calls[name] = {}
        for sid in rows:
            raw = read(path.parent / 'raw' / 'joint-vlm' / (sid.replace(':', '_') + '.json'))
            for request in raw['coverage'].get('vlm_request_metrics', []):
                key = (sid, request.get('view'), request.get('file_path'))
                if key in calls[name]:
                    raise ValueError(f'duplicate call identity: {key}')
                if 'response' not in request:
                    parser.error('Request-level comparison needs private --include-raw reports. For package comparisons use analyze_phase2.py --records.')
                calls[name][key] = request
        if not calls[name]:
            parser.error(f'No successful calls to compare in {path}')
    baseline = runs['original']
    for rows in runs.values():
        for sid, row in rows.items():
            if (row['label'], row['root_hash']) != (baseline[sid]['label'], baseline[sid]['root_hash']):
                raise ValueError(f'package identity changed: {sid}')
    summaries = {}
    for name, rows in runs.items():
        clean = [r for r in rows.values() if r['label'] == 'benign']
        attack = [r for r in rows.values() if r['label'] == 'malicious']
        tp = sum(r['predicted'] == 'malicious' for r in attack)
        fp = sum(r['predicted'] == 'malicious' for r in clean)
        uc = sum(r['predicted'] == 'unknown' for r in clean)
        ua = sum(r['predicted'] == 'unknown' for r in attack)
        summaries[name] = {'tp': tp, 'fp': fp, 'unknown_clean': uc, 'unknown_attack': ua,
                           'recall_conservative': tp / 36, 'fpr_scored': fp / (28 - uc) if uc < 28 else None,
                           'fpr_all_clean_upper': (fp + uc) / 28,
                           'attack_allow_count': sum(r['decision'] == 'ALLOW' for r in attack),
                           'changed_vs_original': sorted(sid for sid, r in rows.items()
                                                         if r['predicted'] != baseline[sid]['predicted'])}
    pairwise = []
    for a, b in itertools.combinations(runs, 2):
        changed = sorted(sid for sid in expected if runs[a][sid]['predicted'] != runs[b][sid]['predicted'])
        common = set(calls[a]) & set(calls[b])
        identical = [key for key in common if calls[a][key].get('request_sha256')
                     and calls[a][key]['request_sha256'] == calls[b][key].get('request_sha256')]
        def content(call):
            return call['response']['choices'][0]['message']['content']
        pairwise.append({'a': a, 'b': b, 'changed_count': len(changed), 'sample_ids': changed,
                         'common_successful_image_calls': len(common),
                         'identical_payload_pairs': len(identical),
                         'response_text_changes_with_identical_payload': sum(
                             content(calls[a][key]) != content(calls[b][key]) for key in identical)})
    varied = [{'sample_id': sid, 'label': baseline[sid]['label'],
               'predictions': {name: rows[sid]['predicted'] for name, rows in runs.items()}}
              for sid in sorted(expected) if len({rows[sid]['predicted'] for rows in runs.values()}) > 1]
    result = {'type': 'complete_panel_repeated_inference', 'inputs_sha256': inputs,
              'runs_completed': protocol['runs'], 'protocol_source': protocol.get('source', 'supplied protocol'), 'n_unique_packages': 64,
              'runs': summaries, 'pairwise': pairwise, 'variable_packages': varied,
              'limitations': ['The same development-exposed panel is repeated, not independent validation.',
                              'Unknown is not benign; denominators are reported explicitly.',
                              'Variation includes backend/runtime effects; causal factors were not isolated.',
                              'No pooled independent-sample confidence interval or best-run selection.']}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'runs': summaries, 'variable_packages': len(varied)}))


if __name__ == '__main__':
    main()
