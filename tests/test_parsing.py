import csv
import os
import tempfile
import unittest
from pathlib import Path

# main.py reads these at import time; the tests never hit the network
os.environ.setdefault(
    'PACKAGE_FILES_URL', 'https://example.invalid/{package}/{version}'
)
os.environ.setdefault('FILE_URL', 'https://example.invalid/{}')

from shai_hulud_analysis.main import (
    RAW_DOWNLOADS_DIR,
    copy_unique_files,
    download_file,
    get_postinstall_file,
    load_next_data,
    write_hashes_csv,
)
from shai_hulud_analysis.unpack import UNIQUE_DIR, wrap_for_webcrack


class FakeResponse:
    def __init__(self, body=b'', json_data=None):
        self.body = body
        self.json_data = json_data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        pass

    def json(self):
        return self.json_data

    def iter_content(self, chunk_size):
        yield self.body


class FakeSession:
    def __init__(self, response):
        self.response = response

    def get(self, url, **kwargs):
        return self.response


def postinstall_of(script):
    session = FakeSession(FakeResponse(json_data={'scripts': {'postinstall': script}}))

    return get_postinstall_file(session, {'package.json': 'url'})


class GetPostinstallFileTest(unittest.TestCase):
    def test_takes_js_argument(self):
        self.assertEqual(postinstall_of('node bundle.js'), 'bundle.js')

    def test_strips_leading_dot_slash(self):
        self.assertEqual(
            postinstall_of('node ./lib/setup.mjs --quiet'), 'lib/setup.mjs'
        )

    def test_strips_quotes(self):
        self.assertEqual(postinstall_of('node "./bundle.js"'), 'bundle.js')

    def test_rejects_non_js_script(self):
        with self.assertRaisesRegex(Exception, 'No JS file'):
            postinstall_of('sh setup.sh')


class WrapForWebcrackTest(unittest.TestCase):
    def test_leaves_plain_code_alone(self):
        self.assertEqual(wrap_for_webcrack('console.log(1)'), 'console.log(1)')

    def test_wraps_esm_bundle_in_block(self):
        code = 'import { createRequire as cr } from "node:module";\nrun();'

        wrapped = wrap_for_webcrack(code)

        self.assertTrue(wrapped.startswith('{\n') and wrapped.endswith('\n}'))
        self.assertIn('const cr = require("node:module").createRequire;', wrapped)
        self.assertNotIn('import', wrapped)


class DownloadFileNameTest(unittest.TestCase):
    def test_malicious_script_name_stays_in_raw_downloads_without_metacharacters(self):
        with tempfile.TemporaryDirectory() as tmp:
            save_dir = Path(tmp)
            raw_dir = save_dir / RAW_DOWNLOADS_DIR
            raw_dir.mkdir()
            session = FakeSession(FakeResponse(body=b'payload'))

            download_file(
                session, 'url', '@scope/pkg', '1.0.0', r'..\..\x&calc%P%^|.js', save_dir
            )

            [saved] = raw_dir.iterdir()

        self.assertRegex(saved.name, r'^[\w.@-]+\.txt$')
        self.assertTrue(saved.name.startswith('@scope-pkg-1.0.0-'))

    def test_formula_script_name_is_quoted_for_the_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            save_dir = Path(tmp)
            (save_dir / RAW_DOWNLOADS_DIR).mkdir()
            session = FakeSession(FakeResponse(body=b'payload'))

            row = download_file(
                session, 'url', 'pkg', '1.0.0', '=HYPERLINK("x").js', save_dir
            )

        self.assertEqual(row['file'], '\'=HYPERLINK("x").js')


class CopyUniqueFilesTest(unittest.TestCase):
    def test_keeps_one_file_per_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            save_dir = Path(tmp)
            raw_dir = save_dir / RAW_DOWNLOADS_DIR
            raw_dir.mkdir()

            for name in ('a-1.0.0-x.js-aaa', 'b-1.0.0-x.js-aaa', 'c-1.0.0-x.js-bbb'):
                (raw_dir / f'{name}.txt').write_text('payload')

            copy_unique_files(save_dir)

            unique = sorted(p.name for p in (save_dir / UNIQUE_DIR).iterdir())

        self.assertEqual(unique, ['a-1.0.0-x.js-aaa.txt', 'c-1.0.0-x.js-bbb.txt'])


class FakePage:
    def __init__(self, status):
        self.status = status

    def goto(self, url, **kwargs):
        return self

    def locator(self, selector):
        raise AssertionError('a 404 page must not wait for __NEXT_DATA__')


class LoadNextDataTest(unittest.TestCase):
    def test_404_fails_without_waiting(self):
        # A plain Exception, not PlaywrightError, so get_file_urls skips the back-off
        with self.assertRaisesRegex(Exception, '404') as ctx:
            load_next_data(FakePage(404), 'url')

        self.assertIs(type(ctx.exception), Exception)


def hash_row(package, sha256):
    return {
        'package': package,
        'version': '1.0.0',
        'file': 'x.js',
        'md5': 'm',
        'sha1': 's',
        'sha256': sha256,
    }


class WriteHashesCsvTest(unittest.TestCase):
    def test_rerun_keeps_earlier_rows_and_updates_repeats(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / 'file_hashes-list.csv'
            write_hashes_csv(csv_path, [hash_row('a', '1'), hash_row('b', '2')])
            write_hashes_csv(csv_path, [hash_row('b', '3')])

            with csv_path.open(encoding='utf-8') as f:
                rows = list(csv.DictReader(f))

        self.assertEqual(
            [(r['package'], r['sha256']) for r in rows], [('a', '1'), ('b', '3')]
        )


if __name__ == '__main__':
    unittest.main()
