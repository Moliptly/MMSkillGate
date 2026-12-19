"""Record public GitHub counters without treating them as verified adoption."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import urllib.request


def get(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'MMSkillGate-evidence',
                                                  'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response), response.headers.get('Link', '')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='Moliptly/MMSkillGate')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+', args.repo):
        parser.error('expected owner/repository')
    if args.output.exists():
        parser.error('evidence output already exists')
    base = 'https://api.github.com/repos/' + args.repo
    repository, _ = get(base)
    releases = []
    url = base + '/releases?per_page=100'
    while url:
        page, link = get(url)
        releases.extend(page)
        match = re.search(r'<(https://api\.github\.com/[^>]+)>; rel="next"', link)
        url = match.group(1) if match else None
    result = {'observed_at_utc': datetime.now(timezone.utc).isoformat(),
              'repository': repository['html_url'], 'source': base,
              'stars': repository['stargazers_count'], 'forks': repository['forks_count'],
              'open_issues_and_prs': repository['open_issues_count'],
              'releases': [{'tag': r['tag_name'], 'published_at': r['published_at'], 'url': r['html_url'],
                            'assets': [{'name': a['name'], 'download_events': a['download_count']}
                                       for a in r['assets']]} for r in releases],
              'verified_external_adoptions': [],
              'official_effective_pr_count': None,
              'limitations': ['Stars, forks and download events are not unique users or verified integrations.',
                              'CI installs, maintainer smoke checks and bots are not independent adoption.',
                              'An empty verified-adoption list means no evidence was recorded, not proof nobody used it.',
                              'The competition registration start and effective-contribution rules need separate evidence.']}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'repository': result['repository'], 'stars': result['stars'], 'forks': result['forks'],
                      'releases': len(releases)}))


if __name__ == '__main__':
    main()
