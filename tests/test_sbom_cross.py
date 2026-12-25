"""Regression tests for the Linux compiler gate and release build transport."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import cross_toolchain as cross


class ToolchainTests(unittest.TestCase):
    def test_reads_only_the_locked_probe_including_attribution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'registry/cache/index.crates.io-test/aws-lc-sys-1.0.crate'
            archive.parent.mkdir(parents=True)
            data = b'// Copyright fixture\nint main(void) { return 0; }\n'
            with tarfile.open(archive, 'w:gz') as tar:
                member = tarfile.TarInfo('aws-lc-sys-1.0/aws-lc/tests/compiler_features_tests/memcmp_invalid_stripped_check.c')
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
            sha = hashlib.sha256(archive.read_bytes()).hexdigest()
            (root / 'Cargo.lock').write_text(
                f'[[package]]\nname = "aws-lc-sys"\nversion = "1.0"\nchecksum = "{sha}"\n')
            with patch.object(cross, 'ROOT', root), patch.dict(os.environ, CARGO_HOME=directory):
                self.assertEqual(cross.probe_source(), data)
                archive.write_bytes(b'changed')
                with self.assertRaisesRegex(RuntimeError, 'Cargo.lock'):
                    cross.probe_source()

    def test_checks_requested_digest_and_platform(self):
        image = 'ghcr.io/cross-rs/test@sha256:' + 'a' * 64
        info = dict(Os='linux', Architecture='amd64', RepoDigests=['other', image])
        with patch.object(subprocess, 'run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = json.dumps([info])
            self.assertEqual(cross.inspect_image(image), info)
            for change in (dict(Architecture='arm64'), dict(RepoDigests=['other'])):
                run.return_value.stdout = json.dumps([info | change])
                with self.assertRaises(RuntimeError):
                    cross.inspect_image(image)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux build runner')
    def test_requires_execution_at_each_optimization_level_with_the_target_drivers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            compiler = root / 'cc'
            compiler.write_text('''#!/bin/bash
case "$1" in
    -dumpmachine) echo arm-unknown-linux-musleabihf ;;
    --version) echo 'GCC fixture' ;;
    -O2|-O3) echo "$1" >> compiled; touch "$5" ;;
    *) exit 2 ;;
esac
''')
            compiler.chmod(0o755)
            (root / 'wrong').write_text('#!/bin/bash\necho x86_64-linux-gnu\n')
            (root / 'wrong').chmod(0o755)
            runner = root / 'qemu-arm'
            runner.write_text('''#!/bin/bash
echo "$1" >> executed
if [[ "$1" == *O3 ]]; then
    case "$CASE" in
        skipped) exit 0 ;;
        bad) echo 'memcmp result 0'; exit 1 ;;
        failed) echo 'memcmp result 97'; exit 1 ;;
    esac
fi
echo 'memcmp result 97'
''')
            runner.chmod(0o755)
            for case in ('success', 'skipped', 'bad', 'failed', 'wrong'):
                with self.subTest(case=case):
                    result = subprocess.run(
                        ['/bin/bash', str(ROOT / 'scripts/probe-cross-toolchain.sh'),
                         'armv7-unknown-linux-musleabihf', 'cc', 'wrong' if case == 'wrong' else 'cc'],
                        env={'PATH': directory + ':/usr/bin', 'TMPDIR': directory, 'CASE': case},
                        capture_output=True, input=b'test source')
                    self.assertEqual(result.returncode == 0, case == 'success', result.stderr)
                    if case == 'wrong':
                        self.assertIn(b'x86_64-linux-gnu', result.stderr)
                    else:
                        self.assertEqual((root / 'compiled').read_text().splitlines(), ['-O2', '-O3'])
                        self.assertEqual((root / 'executed').read_text().splitlines(), ['./probe-O2', './probe-O3'])
                        for item in ('compiled', 'executed'):
                            (root / item).unlink()
