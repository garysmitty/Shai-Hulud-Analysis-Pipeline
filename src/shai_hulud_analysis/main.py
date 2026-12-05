import argparse
import csv
import errno
import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path

import requests
from playwright.sync_api import Browser, Page, sync_playwright
from playwright.sync_api import Error as PlaywrightError
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

from shai_hulud_analysis.unpack import UNIQUE_DIR, unpack_unique_files

# /file/ served both hash kinds in testing; /blob/ rejects non-blob (S-prefixed) hashes
# Base URLs live in .env (see .env.example); run with `uv run --env-file .env pipeline`
PACKAGE_FILES_URL = os.environ['PACKAGE_FILES_URL']
FILE_URL = os.environ['FILE_URL']
RAW_DOWNLOADS_DIR = 'raw_downloads'
BLOCKED_RESOURCES = {'image', 'font', 'media', 'stylesheet'}
# Seconds to wait before each retry; None marks the last attempt
RETRY_DELAYS = (30, 60, 120, None)


def read_packages_from_csv(csv_path: Path):
    packages = []

    # utf-8-sig strips the BOM Excel adds, which would otherwise rename the first header
    with csv_path.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)

        for row in reader:
            pkg = row.get('package')
            ver = row.get('version')
            if pkg and ver:
                packages.append((pkg.strip(), ver.strip()))

    return packages


def log_success(save_dir: Path, package, version, url, filename, sha256_hash):
    log_path = save_dir / 'download_success.log'

    with log_path.open('a', encoding='utf-8') as log_file:
        log_file.write(
            f'{package}@{version} | {filename} | {url} | sha256: {sha256_hash}\n'
        )


def log_failure(save_dir: Path, subject, error):
    log_path = save_dir / 'download_fail.log'

    with log_path.open('a', encoding='utf-8') as log_file:
        log_file.write(f'{subject} | ERROR: {error}\n')


def handle_quarantine(error: OSError, filepath: Path, save_dir: Path, subject, action):
    """Log an antivirus quarantine of filepath, re-raising any other OSError."""
    # Windows antivirus quarantining the file mid-write invalidates the handle (EINVAL) or deletes it
    if filepath.exists() and error.errno != errno.EINVAL:
        raise error

    print(f'{action} {subject} but the file was quarantined by antivirus')
    log_failure(save_dir, subject, f'{action.upper()} BUT QUARANTINED: {error}')


def load_next_data(page: Page, url):
    # __NEXT_DATA__ is in the initial HTML, so there is no need to wait for full load
    response = page.goto(url, wait_until='domcontentloaded')
    # A missing package stays missing, so don't spend the back-off on it
    if response and response.status == 404:
        raise Exception('Package not found in archive (404)')

    return page.locator('#__NEXT_DATA__').text_content(timeout=15_000)


def get_file_urls(page: Page, package, version):
    url = PACKAGE_FILES_URL.format(package=package, version=version)

    print(f'\nVisiting: {url}')

    # The site starts throttling after ~30 rapid requests, so back off and retry
    for delay in RETRY_DELAYS:
        # A throttled load can also time out or drop, so it shares the back-off
        try:
            next_data = load_next_data(page, url)
            break
        except PlaywrightError:
            if delay is None:
                raise

            print(f'Page not ready (likely rate limited), retrying in {delay}s')
            time.sleep(delay)

    if not next_data:
        raise Exception('Page has no __NEXT_DATA__ (blocked or layout changed)')

    # pageProps.files is the whole package tree, nested paths included
    files = json.loads(next_data)['props']['pageProps']['files']

    return {f['path']: FILE_URL.format(f['hash']) for f in files if f['type'] == 'file'}


def get_postinstall_file(session: requests.Session, file_urls):
    response = session.get(file_urls['package.json'], timeout=30)
    response.raise_for_status()

    postinstall = response.json().get('scripts', {}).get('postinstall')
    if not postinstall:
        raise Exception('package.json has no scripts.postinstall')

    # shortcut: takes the first .js/.cjs/.mjs argument, misses non-JS scripts like "sh setup.sh"; extend if needed
    for token in postinstall.split():
        token = token.strip('"\'')
        if token.endswith(('.js', '.cjs', '.mjs')):
            return token.removeprefix('./')

    raise Exception(f'No JS file in postinstall script: {postinstall}')


def excel_safe(value: str) -> str:
    # A leading ' makes Excel show the cell as text instead of running it as a formula
    if value.startswith(('=', '+', '-', '@', '\t', '\r')):
        return f"'{value}"

    return value


def download_file(
    session: requests.Session, url, package, version, script_file, save_dir: Path
):
    # script_file comes from the malicious package.json: drop path separators and cmd.exe metacharacters (& % ^ |)
    safe_name = re.sub(r'[^\w.@-]', '-', f'{package}-{version}-{script_file}')
    base_path = save_dir / RAW_DOWNLOADS_DIR / safe_name

    # The final name needs the hash, so stream to a temp file first; .part is skipped by the *.txt glob
    tmp_path = base_path.with_name(f'{base_path.name}.part')
    hashers = {name: hashlib.new(name) for name in ('md5', 'sha1', 'sha256')}

    with session.get(url, timeout=60, stream=True) as response:
        response.raise_for_status()

        try:
            with tmp_path.open('wb') as f:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    for hasher in hashers.values():
                        hasher.update(chunk)
                    f.write(chunk)
        except OSError as e:
            handle_quarantine(
                e, tmp_path, save_dir, f'{package}@{version}', 'Downloaded'
            )
            return None

    hashes = {name: hasher.hexdigest() for name, hasher in hashers.items()}
    sha256_hash = hashes['sha256']

    # Hash in the name for duplicate detection and integrity verification; .txt so it is never executable
    filepath = base_path.with_name(f'{base_path.stem}-{sha256_hash}.txt')
    output_filename = filepath.name

    try:
        tmp_path.replace(filepath)
    except OSError as e:
        handle_quarantine(e, tmp_path, save_dir, f'{package}@{version}', 'Downloaded')
        return None

    print(f'Downloaded: {output_filename}')
    log_success(save_dir, package, version, url, output_filename, sha256_hash)

    # The attacker names script_file, and analysts open this CSV in Excel
    return {
        'package': package,
        'version': version,
        'file': excel_safe(script_file),
        **hashes,
    }


def read_hashes_csv(csv_path: Path):
    if not csv_path.exists():
        return {}

    with csv_path.open(newline='', encoding='utf-8') as f:
        return {(r['package'], r['version']): r for r in csv.DictReader(f)}


def write_hashes_csv(csv_path: Path, rows):
    # Merge with earlier runs so an interrupted or failing re-run can't shrink the blocklist
    merged = read_hashes_csv(csv_path)
    merged.update({(r['package'], r['version']): r for r in rows})

    # Write beside it and swap, so a cut-off write can't truncate the existing blocklist
    tmp_path = csv_path.with_suffix('.tmp')
    with tmp_path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(
            f, fieldnames=['package', 'version', 'file', 'md5', 'sha1', 'sha256']
        )
        writer.writeheader()
        writer.writerows(merged.values())

    tmp_path.replace(csv_path)

    print(f'Wrote {len(merged)} file hashes to {csv_path}')


def copy_unique_files(save_dir: Path):
    unique_dir = save_dir / UNIQUE_DIR
    # Rebuilt from raw_downloads each run; dedup only sees this run, so old copies would duplicate variants
    shutil.rmtree(unique_dir, ignore_errors=True)
    unique_dir.mkdir(exist_ok=True)

    seen_hashes = set()
    copied = 0

    for filepath in sorted((save_dir / RAW_DOWNLOADS_DIR).glob('*.txt')):
        # download_file put the sha256 at the end of the name
        sha256_hash = filepath.stem.rsplit('-', 1)[1]
        if sha256_hash in seen_hashes:
            continue

        seen_hashes.add(sha256_hash)
        target = unique_dir / filepath.name

        try:
            shutil.copy2(filepath, target)
        except OSError as e:
            handle_quarantine(e, target, save_dir, filepath.name, 'Copied')
            continue

        copied += 1

    print(f'Copied {copied} unique files to {unique_dir}')


def create_page(browser: Browser) -> Page:
    context = browser.new_context(
        viewport={'width': 1920, 'height': 1080},
        user_agent=(
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
            'AppleWebKit/537.36 (KHTML, like Gecko) '
            'Chrome/114.0.0.0 Safari/537.36'
        ),
    )

    # Scripts stay allowed: the Cloudflare challenge may need them
    context.route(
        '**/*',
        lambda route: (
            route.abort()
            if route.request.resource_type in BLOCKED_RESOURCES
            else route.continue_()
        ),
    )

    return context.new_page()


def process_package(page: Page, session: requests.Session, package, version, save_dir):
    try:
        file_urls = get_file_urls(page, package, version)
        script_file = get_postinstall_file(session, file_urls)
        if script_file not in file_urls:
            raise Exception(f'{script_file} not found in package files')

        return download_file(
            session, file_urls[script_file], package, version, script_file, save_dir
        )
    except Exception as e:
        print(f'Error for {package}@{version}: {e}')
        log_failure(save_dir, f'{package}@{version}', str(e))
        # Page retries ran out: the site is blocking us or the tab died, so every next package would too
        if isinstance(e, PlaywrightError):
            raise

        return None


def main():
    parser = argparse.ArgumentParser(
        description="""
This tool is intended to download potentially malicious npm postinstall scripts for research and analysis.
Use at your own risk. The downloaded scripts may be harmful if executed.
Add the --save-dir to your antivirus exclusion list to avoid quarantines.
""",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        'csv_path', type=Path, help='CSV file with "package" and "version" columns'
    )
    parser.add_argument(
        '--save-dir',
        type=Path,
        default=Path.cwd().joinpath('infected_scripts'),
        help='Directory to save downloads and logs (default: ./infected_scripts)',
    )
    args = parser.parse_args()

    save_dir = args.save_dir
    (save_dir / RAW_DOWNLOADS_DIR).mkdir(parents=True, exist_ok=True)

    packages = read_packages_from_csv(args.csv_path)
    if not packages:
        print('No packages found.')
        return

    # Named after the input CSV so a run on another list doesn't overwrite this blocklist
    csv_path = save_dir / f'file_hashes-{args.csv_path.stem}.csv'
    # Resume after a block: re-fetching finished packages would hit the same throttle again
    hashed = read_hashes_csv(csv_path)
    todo = [p for p in packages if p not in hashed]
    print(f'Skipping {len(packages) - len(todo)} packages already in {csv_path.name}')

    with sync_playwright() as playwright, requests.Session() as session:
        # Downloads get throttled too: retry at once, then after 30s, 60s, 120s (or Retry-After)
        adapter = HTTPAdapter(
            max_retries=Retry(total=4, backoff_factor=15, status_forcelist=[429, 503])
        )
        session.mount('https://', adapter)
        session.mount('http://', adapter)

        browser = playwright.chromium.launch(headless=True)

        try:
            page = create_page(browser)

            for package, version in todo:
                row = process_package(page, session, package, version, save_dir)
                # Save each row now: a killed run (closed window) never reaches finally
                if row:
                    write_hashes_csv(csv_path, [row])
        finally:
            browser.close()
            print('\nDone downloading all packages.')

    copy_unique_files(save_dir)
    unpack_unique_files(save_dir)


if __name__ == '__main__':
    main()
