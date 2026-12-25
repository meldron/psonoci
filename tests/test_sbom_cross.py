"""Regression tests for the Linux compiler gate and release build transport."""
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import cross_toolchain as cross
import linux_build


class ToolchainTests(unittest.TestCase):
    def test_release_pins_reject_mutable_wrong_and_modified_images(self):
        target = 'x86_64-unknown-linux-musl'
        image = f'ghcr.io/cross-rs/{target}@sha256:' + 'c' * 64
        with tempfile.TemporaryDirectory() as directory, patch.object(cross, 'ROOT', Path(directory)):
            path = cross.ROOT / 'Cross.toml'
            config = f'[target.{target}]\nimage = "{image}"\n'
            path.write_text(config)
            self.assertEqual(cross.pinned_image(target), image)
            for invalid in (
                config.replace(image, f'ghcr.io/cross-rs/{target}:edge'),
                config.replace(image, image[:-1]),
                config.replace('cross-rs/x86_64', 'cross-rs/aarch64'),
                config.replace('ghcr.io/cross-rs', 'example.com/custom'),
                config + 'pre-build = ["true"]',
                config + 'dockerfile = "Dockerfile"',
                '[build]\npre-build = ["true"]\n' + config,
            ):
                with self.subTest(config=invalid), self.assertRaises(RuntimeError):
                    path.write_text(invalid)
                    cross.pinned_image(target)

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
        info = {'Os': 'linux', 'Architecture': 'amd64', 'RepoDigests': ['other', image]}
        with patch.object(subprocess, 'run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = json.dumps([info])
            self.assertEqual(cross.inspect_image(image), info)
            for change in ({'Architecture': 'arm64'}, {'RepoDigests': ['other']}):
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
                        ['/bin/bash', str(cross.ROOT / 'scripts/probe-cross-toolchain.sh'),
                         'armv7-unknown-linux-musleabihf', 'cc', 'wrong' if case == 'wrong' else 'cc'],
                        env={'PATH': directory + ':/usr/bin', 'TMPDIR': directory, 'CASE': case},
                        check=False, capture_output=True, input=b'test source')
                    self.assertEqual(result.returncode == 0, case == 'success', result.stderr)
                    if case == 'wrong':
                        self.assertIn(b'x86_64-linux-gnu', result.stderr)
                    else:
                        self.assertEqual((root / 'compiled').read_text().splitlines(), ['-O2', '-O3'])
                        self.assertEqual((root / 'executed').read_text().splitlines(), ['./probe-O2', './probe-O3'])
                        for item in ('compiled', 'executed'):
                            (root / item).unlink()


class LinuxBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.target = 'armv7-unknown-linux-gnueabihf'
        self.image = f'ghcr.io/cross-rs/{self.target}@sha256:' + 'b' * 64

    def test_release_cli_cannot_override_the_image_or_linker(self):
        helper = cross.ROOT / 'scripts/build-with-runtime-evidence.py'
        for option, value, message in (('--image', self.image, '--image'), ('--linker', 'custom-ld', 'linker')):
            with self.subTest(option=option):
                result = subprocess.run(
                    [sys.executable, str(helper), '--target', self.target, '--cross', option, value],
                    check=False, capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)

    def test_linux_link_evidence_is_tied_to_the_tools_and_target(self):
        gnu = {'target': self.target, 'builderImage': self.image, 'cargoAuditableVersion': '1.0',
               'imports': [{'name': 'libc.so.6'}, {'name': 'ld-linux-armhf.so.3',
                                                   'interpreterPath': '/lib/ld-linux-armhf.so.3'}],
               'components': [{'name': 'glibc', 'version': '2.23'}]}
        musl = gnu | {'target': 'aarch64-unknown-linux-musl', 'imports': [], 'components': [],
                      'awsLc': {'version': '5.16.0'}}
        for evidence in (gnu, musl):
            linux_build.verify_evidence(evidence, evidence['target'], self.image, '1.0')
        with self.assertRaises(RuntimeError):
            linux_build.verify_evidence(gnu, musl['target'], self.image, '1.0')
        no_aws = musl.copy()
        del no_aws['awsLc']
        for invalid in (gnu | {'builderImage': 'other'}, gnu | {'cargoAuditableVersion': 'other'},
                        gnu | {'imports': []}, gnu | {'awsLc': {}}, no_aws,
                        gnu | {'components': [{'name': 'glibc', 'version': '2.39'}]},
                        musl | {'imports': [{'name': 'libc.so'}]}):
            with self.subTest(evidence=invalid), self.assertRaises(RuntimeError):
                linux_build.verify_evidence(invalid, invalid['target'], self.image, '1.0')

    def test_transfers_only_the_selected_sysroot_and_tools(self):
        sysroot = self.root / 'sysroot'
        tools = ('bin/cargo', 'bin/rustc', 'bin/rustdoc', 'lib/libLLVM.so.1', 'lib/librustc_driver.so',
                 f'lib/rustlib/{linux_build.HOST}/lib/libstd.rlib', f'lib/rustlib/{self.target}/lib/libstd.rlib')
        for path in (*tools, 'bin/extra', 'lib/rustlib/other/lib/libstd.rlib', 'share/docs', 'credentials.toml'):
            (sysroot / path).parent.mkdir(parents=True, exist_ok=True)
            (sysroot / path).write_text('input')
        output = self.root / 'stage'
        recorder = self.root / 'recorder'
        plugin = self.root / 'cargo-auditable'
        recorder.touch()
        plugin.touch()
        with patch.object(subprocess, 'check_output', return_value=str(sysroot)):
            linux_build.stage_tools(output, self.target, recorder, plugin)
        transferred = {p.relative_to(output / 'rust').as_posix() for p in output.rglob('*') if p.is_file()}
        self.assertEqual(transferred, {*tools, 'bin/sbom-linker', 'bin/cargo-auditable'})

    def test_only_selected_sources_and_the_openssl_index_are_transferred(self):
        source = self.root / 'repo'
        openssl = source / linux_build.OPENSSL
        openssl.mkdir(parents=True)
        for path in ('Cargo.toml', 'Cargo.lock', '.cargo/config.toml', 'build.rs', 'LICENSE',
                     'rust-toolchain.toml', 'src/main.rs', 'vendor/openssl-src/Cargo.toml',
                     'vendor/openssl-src/src/lib.rs', 'vendor/openssl-src/openssl/VERSION.dat'):
            (source / path).parent.mkdir(parents=True, exist_ok=True)
            (source / path).write_text('tracked')
        for repo, item in ((source, 'src'), (openssl, 'VERSION.dat')):
            subprocess.run(['git', 'init', '-q'], cwd=repo, check=True)
            subprocess.run(['git', 'add', item], cwd=repo, check=True)
        for path in ('src/untracked.rs', 'psonoci.toml', '.env', '.cargo/credentials.toml',
                     'vendor/openssl-src/openssl/ignored.key'):
            (source / path).write_text('private')
        with patch.object(linux_build, 'ROOT', source):
            work = self.root / 'work'
            linux_build.stage_sources(work)
            for path in ('src/main.rs', '.cargo/config.toml', 'vendor/openssl-src/openssl/VERSION.dat'):
                self.assertEqual((work / path).read_text(), 'tracked')
            self.assertTrue(all(p.read_text() == 'tracked' for p in work.rglob('*') if p.is_file()))
            (source / 'src/main.rs').unlink()
            (source / 'src/main.rs').symlink_to(source / '.env')
            with self.assertRaisesRegex(RuntimeError, 'regular release input'):
                linux_build.stage_sources(self.root / 'second')

    def test_remote_transport_does_not_mount_the_host_or_forward_secrets(self):
        commands = self.transport()
        create = commands[0]
        self.assertEqual(create[:2], ['docker', 'create'])
        self.assertIn(self.image, create)
        self.assertIn('AWS_LC_SYS_USE_SYSTEM=0', create)
        self.assertIn('AWS_LC_SYS_STATIC=1', create)
        self.assertIn('OPENSSL_STATIC=1', create)
        self.assertIn('OPENSSL_NO_VENDOR=0', create)
        self.assertIn('CARGO_BUILD_JOBS=2', create)
        self.assertIn('RUSTFLAGS=-C target-feature=+crt-static', create)
        self.assertEqual(create[create.index('--network') + 1], 'none')
        self.assertFalse(set(create) & {'--mount', '-v', '--volume', '--privileged'})
        self.assertNotIn('private', str(commands))
        self.assertIn(['docker', 'start', '--attach', 'container'], commands)
        self.assertIn(['docker', 'wait', 'container'], commands)
        self.assertEqual([cmd[2] for cmd in commands if cmd[:2] == ['docker', 'cp'] and cmd[2].startswith('container:')],
                         [f'container:/work/target/{self.target}/release/psonoci',
                          f'container:/work/target/{self.target}/release/runtime-capture',
                          'container:/work/target/cargo-timings/.'])

    def test_cleanup_on_failed_transfer_build_and_export(self):
        for failure in ('upload', 'start', 'exit', 'export'):
            with self.subTest(failure=failure):
                commands = self.transport(failure)
                if failure != 'export':
                    self.assertFalse(any(c[:2] == ['docker', 'cp'] and c[2].startswith('container:')
                                         for c in commands))

    def transport(self, failure=None):
        commands = []

        def run(command, **kwargs):
            commands.append(command)
            if command[:2] == ['docker', 'create']:
                return 'container\n'
            if command[:2] == ['docker', 'wait']:
                return '7\n' if failure == 'exit' else '0\n'
            if command[:2] == ['docker', 'cp']:
                phase = 'export' if command[2].startswith('container:') else 'upload'
                if failure == phase:
                    raise subprocess.CalledProcessError(1, command)
            if failure == 'start' and command[:2] == ['docker', 'start']:
                raise subprocess.CalledProcessError(1, command)

        (self.root / 'scripts').mkdir(exist_ok=True)
        (self.root / 'scripts/build-linux.sh').write_text('build')
        environment = {'GPG_PRIVATE_KEY': 'private', 'CI_JOB_TOKEN': 'private', 'CARGO_BUILD_JOBS': '2',
                       'AWS_LC_SYS_USE_SYSTEM': '0', 'AWS_LC_SYS_STATIC': '1',
                       'RUSTFLAGS': '-C target-feature=+crt-static'}
        with (patch('builtins.print'), patch.object(linux_build, 'ROOT', self.root), patch.object(linux_build, 'stage_sources'),
              patch.object(linux_build, 'stage_tools'), patch.object(subprocess, 'run', run),
              patch.object(subprocess, 'check_output', run)):
            args = (self.target, self.image, self.root / 'recorder', self.root / 'plugin', environment)
            if failure:
                error = RuntimeError if failure == 'exit' else subprocess.CalledProcessError
                with self.assertRaises(error):
                    linux_build.build(*args)
            else:
                linux_build.build(*args)
        self.assertEqual(commands[-1], ['docker', 'rm', '--force', '--volumes', 'container'])
        return commands
