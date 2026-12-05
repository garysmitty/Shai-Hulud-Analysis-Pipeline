import argparse
import re
import shutil
import subprocess
from pathlib import Path

UNIQUE_DIR = 'unique_versions'
UNPACKED_DIR = 'unpacked'
# webcrack and Node come from package-lock.json so no unpinned release is fetched at run time.
# webcrack's isolated-vm dependency has no prebuilt binary for Node 26, so it runs on the npm-provided Node 24
# shortcut: assumes an editable install (uv run), switch to a configurable path if the package is ever built
NODE_PROJECT = Path(__file__).resolve().parents[2]
# webpack's ESM output has a top-level import, which can't sit inside a block
ESM_CREATE_REQUIRE = re.compile(
    r'import\s*\{\s*createRequire\s+as\s+(\w+)\s*\}\s*from\s*["\']node:module["\'];?'
)


def wrap_for_webcrack(code: str) -> str:
    # webcrack's webpack 5 unpacker only matches a runtime inside a block, and ESM bundles have none
    if not ESM_CREATE_REQUIRE.search(code):
        return code

    code = ESM_CREATE_REQUIRE.sub(
        r'const \1 = require("node:module").createRequire;', code, count=1
    )

    return '{\n' + code + '\n}'


def unpack_file(npx, filepath: Path, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)

    webcrack_input = out_dir / 'webcrack-input.txt'
    # Samples are untrusted bytes; surrogateescape passes invalid UTF-8 through instead of raising
    code = filepath.read_text(encoding='utf-8', errors='surrogateescape')
    webcrack_input.write_text(
        wrap_for_webcrack(code), encoding='utf-8', errors='surrogateescape'
    )

    # npx runs from NODE_PROJECT, so relative paths would resolve against the wrong directory
    subprocess.run(
        [
            npx,
            '--no-install',
            '--loglevel',
            'error',
            'webcrack',
            str(webcrack_input.resolve()),
            '--output',
            str((out_dir / 'webcrack').resolve()),
            '--force',
        ],
        cwd=NODE_PROJECT,
        check=True,
        capture_output=True,
        text=True,
        encoding='utf-8',
    )


def find_npx() -> str:
    # npx is npx.cmd on Windows, which subprocess only finds through its full path
    npx = shutil.which('npx')
    if npx is None:
        raise FileNotFoundError('npx not found; install Node.js')

    if not (NODE_PROJECT / 'node_modules' / '.bin').is_dir():
        raise FileNotFoundError(f'webcrack not installed; run npm ci in {NODE_PROJECT}')

    return npx


def unpack_unique_files(save_dir: Path):
    npx = find_npx()
    out_root = save_dir / UNPACKED_DIR
    done = 0

    for filepath in sorted((save_dir / UNIQUE_DIR).glob('*.txt')):
        print(f'\nUnpacking: {filepath.name}')
        # Drop the sha256 suffix to keep webcrack's nested module paths under Windows' 260-char limit
        out_dir = out_root / filepath.stem.rsplit('-', 1)[0]

        try:
            unpack_file(npx, filepath, out_dir)
        except subprocess.CalledProcessError as e:
            print(f'{e.cmd[4:]} failed for {filepath.name}:\n{e.stderr}')
            continue
        except OSError as e:
            # Usually antivirus quarantining the unpacked output
            print(f'Could not write output for {filepath.name}: {e}')
            continue

        done += 1

    print(f'\nUnpacked {done} files into {out_root}')


def main():
    parser = argparse.ArgumentParser(
        description='Run webcrack on every unique downloaded script.'
    )
    parser.add_argument(
        '--save-dir',
        type=Path,
        default=Path.cwd().joinpath('infected_scripts'),
        help='Directory holding unique_versions/ (default: ./infected_scripts)',
    )
    args = parser.parse_args()

    unpack_unique_files(args.save_dir)


if __name__ == '__main__':
    main()
