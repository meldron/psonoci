#!/usr/bin/env python3
"""Exercise the host link recorder with native objects and a Cargo build."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import runtime_evidence as runtime

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='psonoci-recorder-tests-') as directory:
    binary = Path(directory) / ('recorder-tests.exe' if os.name == 'nt' else 'recorder-tests')
    release = Path(directory) / 'target/release'
    capture_dir = release / 'runtime-capture'
    environment = dict(os.environ, PSONOCI_SBOM_TARGET='x86_64-unknown-linux-gnu',
                       PSONOCI_SBOM_LINKER='cc', PSONOCI_SBOM_RELEASE_DIR=str(release))
    subprocess.run(['rustc', '--edition=2024', '--test', str(root / 'scripts/sbom-linker.rs'), '-o', str(binary)],
                   cwd=root, env=environment, check=True)
    subprocess.run([str(binary)], check=True)
    if sys.platform.startswith('linux'):
        # An actual native object must survive argument/trace capture, even
        # though it is not a Cargo archive or a recognized startup object.
        linker = shutil.which('cc')
        if not linker:
            raise RuntimeError('cc is required for the native-object integration test')
        environment['PSONOCI_SBOM_LINKER'] = linker
        environment['CCACHE_DIR'] = str(Path(directory) / 'ccache')
        recorder = Path(directory) / 'recorder'
        subprocess.run(['rustc', '--edition=2024', str(root / 'scripts/sbom-linker.rs'), '-o', str(recorder)],
                       cwd=root, env=environment, check=True)
        main = Path(directory) / 'main.c'
        codec = Path(directory) / 'codec.c'
        main.write_text('extern int codec(void); int main(void) { return codec() != 42; }\n')
        codec.write_text('int codec(void) { return 42; }\n')
        output = Path(directory) / 'psonoci'
        objects = [Path(directory) / 'psonoci.unit.rcgu.o', Path(directory) / 'codec.o']
        for source, obj in zip((main, codec), objects):
            subprocess.run([linker, '-c', str(source), '-o', str(obj)], env=environment, check=True)
        subprocess.run([str(recorder), *(str(obj) for obj in objects), '-o', str(output)],
                       env=environment, check=True, capture_output=True)
        capture = json.loads((capture_dir / 'capture.json').read_text())
        roles = {Path(item['path']).name: item['role'] for item in capture['inputs']}
        if roles.get('codec.o') != 'provider' or roles.get(objects[0].name) != 'root-rust-object':
            raise RuntimeError(f'Native object coverage regression: {roles}')
        subprocess.run([str(output)], check=True)
        print('Native-object final-link integration test passed')

        # Cargo can move intermediate outputs without moving the public binary.
        project = Path(directory) / 'fixture'
        (project / 'src').mkdir(parents=True)
        manifest = project / 'Cargo.toml'
        manifest.write_text('[package]\nname = "fixture"\nversion = "0.0.0"\nedition = "2024"\n')
        (project / 'src/lib.rs').write_text('pub fn answer() -> u32 { 42 }\n')
        (project / 'src/main.rs').write_text('fn main() { assert_eq!(fixture::answer(), 42); }\n')
        build = subprocess.run(
            ['cargo', 'rustc', '--offline', '--release', '--bin', 'fixture',
             '--manifest-path', str(manifest), '--target-dir', str(release.parent),
             '--message-format=json-render-diagnostics', '--', '-C', f'linker={recorder}'],
            cwd=root, env=environment, capture_output=True, check=False)
        if build.returncode:
            sys.stderr.buffer.write(build.stderr)
            build.check_returncode()
        (capture_dir / 'cargo.jsonl').write_bytes(build.stdout)
        capture = json.loads((capture_dir / 'capture.json').read_text())
        reported = runtime.cargo_rlib_paths(capture_dir)
        linked = {runtime.normalized_path(item['path']) for item in capture['inputs']}
        if not reported or not reported.issubset(linked):
            raise RuntimeError('Cargo library outputs do not match the recorded link inputs')
        if (capture_dir / 'binary').read_bytes() != (release / 'fixture').read_bytes():
            raise RuntimeError('Captured executable differs from the final Cargo binary')
        print('Cargo final-link integration test passed')
