"""Transfer a Linux evidence build to a local or remote Docker daemon."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

import cross_toolchain

ROOT = Path(__file__).resolve().parents[1]
HOST = 'x86_64-unknown-linux-gnu'
STATIC_HOST = 'x86_64-unknown-linux-musl'
OPENSSL = Path('vendor/openssl-src/openssl')


def prepare(target: str, image: str) -> str:
    if target not in cross_toolchain.LINUX_TARGETS or not re.fullmatch(
            rf'ghcr\.io/cross-rs/{re.escape(target)}@sha256:[0-9a-f]{{64}}', image):
        raise RuntimeError(f'{target} requires a digest-pinned upstream Cross image')
    version = tomllib.loads((ROOT / 'rust-toolchain.toml').read_text())['toolchain']['channel']
    rustc = subprocess.check_output(['rustc', '-vV'], cwd=ROOT, text=True).splitlines()
    if f'host: {HOST}' not in rustc or f'release: {version}' not in rustc:
        raise RuntimeError(f'Linux evidence builds require Rust {version} on {HOST}')
    subprocess.run(['rustup', 'target', 'add', *sorted({target, STATIC_HOST})], cwd=ROOT, check=True)
    return cross_toolchain.check_toolchain(target, image)


def stage_sources(work: Path):
    # Never stage the checkout as a whole, even if it has a .dockerignore.
    # In particular, .cargo/credentials.toml and the submodule's .git file
    # must stay on the client. Include only tracked Rust sources.
    paths = ['Cargo.toml', 'Cargo.lock', 'build.rs', 'LICENSE', '.cargo/config.toml',
             'rust-toolchain.toml', 'vendor/openssl-src/Cargo.toml', 'vendor/openssl-src/src/lib.rs']
    tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', 'src/*.rs'], cwd=ROOT)
    paths.extend(os.fsdecode(path) for path in tracked.split(b'\0') if path)
    for path in paths:
        source = ROOT / path
        if source.resolve() != source or not source.is_file():
            raise RuntimeError(f'Expected a regular release input: {path}')
        (work / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, work / path)
    # The caller has verified the clean, pinned submodule and adapter. Use
    # the Git index so ignored files and nested submodules never get copied.
    subprocess.run(['git', 'checkout-index', '--all', f'--prefix={work / OPENSSL}/'],
                   cwd=ROOT / OPENSSL, check=True)


def stage_tools(directory: Path, target: str, recorder: Path, auditable: Path):
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], cwd=ROOT, text=True).strip())
    tools = directory / 'rust'
    (tools / 'bin').mkdir(parents=True)
    for name in ('cargo', 'rustc', 'rustdoc'):
        shutil.copy2(sysroot / 'bin' / name, tools / 'bin')
    shutil.copy2(auditable, tools / 'bin/cargo-auditable')
    shutil.copy2(recorder, tools / 'bin/sbom-linker')
    for triple in (HOST, target):
        path = Path('lib/rustlib') / triple
        shutil.copytree(sysroot / path, tools / path)
    for path in (sysroot / 'lib').glob('lib*.so*'):
        shutil.copy2(path, tools / 'lib')


def verify_evidence(evidence: dict, target: str, image: str, auditable_version: str):
    """Check the actual link and ELF imports against the selected Linux build."""
    if (evidence['target'] != target or evidence['builderImage'] != image
            or evidence['cargoAuditableVersion'] != auditable_version):
        raise RuntimeError('Captured target, builder or cargo-auditable differs from the selected build')
    if 'musl' in target:
        if evidence['imports']:
            raise RuntimeError(f'{target} must be static, found imports {evidence["imports"]}')
    else:
        imports = {item['name']: item.get('interpreterPath') for item in evidence['imports']}
        if 'libc.so.6' not in imports or imports.get('ld-linux-armhf.so.3') != '/lib/ld-linux-armhf.so.3':
            raise RuntimeError(f'{target} requires dynamically linked hard-float glibc')
        versions = {c['version'] for c in evidence['components'] if c['name'] == 'glibc'}
        if versions != {'2.23'}:
            raise RuntimeError(f'Review the ARMv7 GNU glibc 2.23 baseline before switching to {versions}')
    if ('awsLc' in evidence) != target.startswith(('x86_64-', 'aarch64-')):
        raise RuntimeError(f'Unexpected AWS-LC linkage for {target}')


def build(target: str, image: str, recorder: Path, auditable: Path, environment: dict):
    # Only these settings cross the Docker boundary. Keep the image's target
    # CC, CXX, AR, linker and sysroot, and never forward tokens or host paths.
    settings = {'CARGO_HOME': '/cargo', 'OPENSSL_NO_VENDOR': '0', 'OPENSSL_STATIC': '1'}
    for name in ('AWS_LC_SYS_USE_SYSTEM', 'AWS_LC_SYS_STATIC'):
        settings[name] = environment[name]
    for name in ('CARGO_BUILD_JOBS', 'RUSTFLAGS'):
        if name in environment:
            settings[name] = environment[name]
    flags = [arg for key, value in settings.items() for arg in ('--env', f'{key}={value}')]
    script = (ROOT / 'scripts/build-linux.sh').read_text()
    container = subprocess.check_output([
        'docker', 'create', '--platform', cross_toolchain.PLATFORM, '--network', 'none',
        '--workdir', '/work', *flags, '--entrypoint', '/bin/bash', image,
        '-c', script, 'build-linux', target], text=True).strip()
    try:
        print(f'Staging {target} sources, locked crates and Rust tools', flush=True)
        with tempfile.TemporaryDirectory(dir=recorder.parent) as temp:
            directory = Path(temp)
            stage_sources(directory / 'work')
            stage_tools(directory, target, recorder, auditable)
            # Resolve the locked registry sources on the client. No host
            # Cargo home, registry credentials or network inside the builder.
            subprocess.run(['cargo', 'vendor', '--locked', '--quiet', '--versioned-dirs',
                            str(directory / 'crates')], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
            print(f'Copying build inputs to {container[:12]}', flush=True)
            subprocess.run(['docker', 'cp', f'{directory}/.', f'{container}:/'], check=True)
        subprocess.run(['docker', 'start', '--attach', container], check=True)
        status = subprocess.check_output(['docker', 'wait', container], text=True).strip()
        if status != '0':
            raise RuntimeError(f'{target} build container exited with status {status}')
        print(f'Collecting {target} binary, link evidence and timings', flush=True)
        release = ROOT / 'target' / target / 'release'
        release.mkdir(parents=True, exist_ok=True)
        for name in ('psonoci', 'runtime-capture'):
            subprocess.run(['docker', 'cp', f'{container}:/work/target/{target}/release/{name}',
                            str(release)], check=True)
        timings = ROOT / 'target/cargo-timings'
        timings.mkdir(exist_ok=True)
        subprocess.run(['docker', 'cp', f'{container}:/work/target/cargo-timings/.', str(timings)], check=True)
    finally:
        subprocess.run(['docker', 'rm', '--force', '--volumes', container], check=True)
