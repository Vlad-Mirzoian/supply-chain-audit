#!/usr/bin/env python3
"""Recreate the experiment inputs of the thesis (Section 4) from reproduce/corpus.json.

    python3 reproduce/fetch_corpus.py [--dest DIR] [--sources] [--only ID[,ID...]]

Files of projects with source=github are downloaded from raw.githubusercontent.com at the
pinned commit; constructed inputs (source=included) are copied from reproduce/inputs. Every
file is checked against the SHA-256 recorded in corpus.json. --sources also checks out the
full source tree of the projects used for reachability (git, depth 1) into corpus/src.
The layout under DEST is the one the stored runs scanned (corpus/a/NodeGoat, ...).
GitHub limits the number of downloads (HTTP 429): the script then waits and goes on. After an
interruption run the same command again; files that are already there are not downloaded twice.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def fetch(url):
    failed = limited = 0
    while True:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'ssca-reproduce'}), timeout=60) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001 - report the last error
            if isinstance(e, urllib.error.HTTPError) and e.code == 429 and limited < 8:
                after = e.headers.get('Retry-After') or ''
                wait = min(int(after) + 1 if after.isdigit() else 60 * 2 ** limited, 900)
                limited += 1
                print(f'    GitHub limits the downloads (HTTP 429), next try in {wait} s', file=sys.stderr)
                time.sleep(wait)
                continue
            failed += 1
            if failed == 3 or limited == 8:
                sys.exit(f'{url}: {e}\nRun the command again: files that are already there are not downloaded twice.')


def present(path, want):
    """The content of a file that an earlier run has downloaded, or None."""
    if not os.path.isfile(path):
        return None
    data = open(path, 'rb').read()
    return data if sha256(data) == want else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dest', default='.', help='working directory to create corpus/ in (default: .)')
    ap.add_argument('--sources', action='store_true', help='also check out full source trees for --reachability')
    ap.add_argument('--only', default='', help='comma-separated project ids')
    a = ap.parse_args()
    doc = json.load(open(os.path.join(HERE, 'corpus.json')))
    only = set(filter(None, a.only.split(',')))
    bad = 0
    for p in doc['projects']:
        if only and p['id'] not in only:
            continue
        base = os.path.join(a.dest, p['path'])
        for rel, want in p['files'].items():
            dst = os.path.join(base, rel)
            if p['source'] == 'github':
                data = present(dst, want)
                if data is None:
                    data = fetch(f"https://raw.githubusercontent.com/{p['repo']}/{p['commit']}/{rel}")
            else:
                data = open(os.path.join(HERE, 'inputs', p['path'], rel), 'rb').read()
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            open(dst, 'wb').write(data)
            for extra in p.get('also_at', []):
                x = os.path.join(a.dest, extra, rel)
                os.makedirs(os.path.dirname(x), exist_ok=True)
                open(x, 'wb').write(data)
            if sha256(data) != want:
                bad += 1
                print(f'MISMATCH {p["id"]}: {rel}', file=sys.stderr)
        if a.sources and p.get('source_tree'):
            tree = os.path.join(a.dest, p['source_tree'])
            if not os.path.isdir(os.path.join(tree, '.git')):
                os.makedirs(tree, exist_ok=True)
                run = lambda *c: subprocess.run(['git', '-C', tree, *c], check=True, capture_output=True)
                run('init', '-q'); run('remote', 'add', 'origin', f"https://github.com/{p['repo']}.git")
                run('fetch', '-q', '--depth', '1', 'origin', p['commit']); run('checkout', '-q', 'FETCH_HEAD')
        print(f"ok  {p['id']:28s} {len(p['files'])} files  {p['path']}")
    if bad:
        sys.exit(f'{bad} file(s) differ from corpus.json')


if __name__ == '__main__':
    main()
