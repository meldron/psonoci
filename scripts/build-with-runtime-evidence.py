#!/usr/bin/env python3
"""Build psonoci and collect runtime evidence in the same build environment."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import linux_build
import runtime_evidence as runtime_info

ROOT = Path(__file__).resolve().parents[1]
CROSS_LINKERS = {
    'x86_64-unknown-linux-musl': 'x86_64-linux-musl-gcc',
    'aarch64-unknown-linux-musl': 'aarch64-linux-musl-gcc',
    'armv7-unknown-linux-musleabihf': 'arm-linux-musleabihf-gcc',
    'armv7-unknown-linux-gnueabihf': 'arm-linux-gnueabihf-gcc',
}


def run(command, **kwargs):
    return subprocess.run(command, cwd=ROOT, check=True, **kwargs)


def installed_auditable_version(environment, executable=None):
    command = ['cargo', 'install', '--list']
    if executable:
        command.extend(['--root', str(executable.parent.parent)])
    output = subprocess.check_output(command, cwd=ROOT, env=environment, text=True)
    versions = re.findall(r'^cargo-auditable v([^\s:]+):$', output, re.MULTILINE)
    expected = runtime_info.pinned_tools()['CARGO_AUDITABLE_VERSION']
    if versions != [expected]:
        raise RuntimeError(f'Install cargo-auditable {expected}; installed Cargo package record is {versions}')
    return versions[0]


def prepare_remote_cross_image(target, base_image, environment):
    # Cross 0.2.5's remote backend does not run custom_image_build. Execute the
    # same reviewed pre-build commands explicitly, before handing it an image.
    config = tomllib.loads((ROOT / 'Cross.toml').read_text())
    commands = config['target'][target].get('pre-build')
    if not isinstance(commands, list) or not commands or not all(isinstance(c, str) for c in commands):
        raise RuntimeError('remote evidence builds require the target pre-build command list')
    script = '\n'.join(commands)
    key = hashlib.sha256((base_image + '\n' + target + '\n' + script).encode()).hexdigest()
    image = 'psonoci-sbom-remote:' + key
    directory = ROOT / '.sbom-tools' / target
    directory.mkdir(parents=True, exist_ok=True)
    dockerfile = directory / 'Dockerfile.remote'
    dockerfile.write_text(f'FROM {base_image}\nARG CROSS_CMD\nRUN eval "$CROSS_CMD"\n')
    run(['docker', 'build', '--file', str(dockerfile), '--tag', image,
         '--build-arg', 'CROSS_CMD=' + script, str(ROOT)], env=environment)
    return image


def enrich_rust_runtime(target, evidence, environment, *, target_installed=False):
    if target not in runtime_info.RUST_RUNTIME_TARGETS:
        return
    # Cross captures inputs inside its toolchain. Verify them against the same
    # target distribution installed on the host before assigning Cargo versions.
    # Native and Cross builds both use the repository's pinned Rust toolchain.
    if not target_installed:
        run(['rustup', 'target', 'add', target], env=environment)
    sysroot = subprocess.check_output(['rustc', '--print', 'sysroot'], cwd=ROOT,
                                      env=environment, text=True).strip()
    catalog = ROOT / '.sbom-tools' / 'rust-runtime' / target
    script = str(ROOT / 'scripts/enrich-rust-runtime.py')
    command = [os.fspath(Path(os.sys.executable)), script]
    common = ['--evidence', str(evidence), '--catalog', str(catalog)]
    run([*command, 'prepare', *common], env=environment)
    # Replace the sidecar only after enrichment and its validation succeed.
    enriched = evidence.with_suffix('.enriched.json')
    enriched.unlink(missing_ok=True)
    run([*command, 'enrich', *common, '--sysroot', sysroot, '--output', str(enriched)], env=environment)
    enriched.replace(evidence)


def msvc_environment(environment):
    vswhere = Path(environment.get('ProgramFiles(x86)', 'C:/Program Files (x86)')) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    installation = subprocess.check_output([str(vswhere), '-latest', '-products', '*', '-requires',
                                           'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath'], text=True).strip()
    if not installation:
        raise RuntimeError('MSVC installation not found')
    batch = Path(installation) / 'Common7/Tools/VsDevCmd.bat'
    # A command string nested in a subprocess argument is quoted by Python a
    # second time. A small batch file keeps cmd.exe quoting local to cmd.exe.
    launcher = ROOT / '.sbom-tools' / 'msvc-environment.cmd'
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text(f'@echo off\ncall "{batch}" -no_logo -arch=amd64 -host_arch=amd64 >nul\nif errorlevel 1 exit /b %errorlevel%\nset\n', newline='\r\n')
    result = run([environment.get('COMSPEC', 'cmd.exe'), '/d', '/c', str(launcher)],
                 text=True, capture_output=True)
    environment.update((key.upper(), value) for line in result.stdout.splitlines()
                       if '=' in line and not line.startswith('=') for key, value in [line.split('=', 1)])
    linker = shutil.which('link.exe', path=environment.get('PATH'))
    if not linker:
        raise RuntimeError('MSVC linker unavailable after VsDevCmd')
    return linker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True)
    parser.add_argument('--cross', action='store_true')
    parser.add_argument('--image', help='Cross base image (resolved to a digest before building)')
    parser.add_argument('--linker', help='Explicit real linker driver; no shell command')
    args = parser.parse_args()
    environment = dict(os.environ)
    if args.cross and 'windows' in args.target:
        parser.error('Windows runtime evidence requires a native Windows build runner')
    upstream = args.cross and args.image and args.image.startswith('ghcr.io/cross-rs/')
    auditable = None
    if upstream:
        if args.linker:
            parser.error('the upstream image supplies the verified target linker')
        plugin = shutil.which('cargo-auditable')
        if not plugin:
            parser.error('cargo-auditable is required on PATH')
        auditable = Path(plugin).absolute()
    auditable_version = installed_auditable_version(environment, auditable)
    openssl_source = runtime_info.vendored_openssl_source(verify_checkout=True) if 'linux' in args.target else None
    for key, value in environment.items():
        prefix = args.target.replace('-', '_').upper()
        if key in ('OPENSSL_NO_VENDOR', prefix + '_OPENSSL_NO_VENDOR') and value != '0':
            parser.error(f'{key} disables the required vendored OpenSSL build')
        if key in ('OPENSSL_STATIC', prefix + '_OPENSSL_STATIC') and value == '0':
            parser.error(f'{key} disables the required static OpenSSL build')
    # aws-lc-sys can discover a system installation even without an explicit
    # path. Only attribute its vendored sources when building them statically.
    environment.update(AWS_LC_SYS_USE_SYSTEM='0', AWS_LC_SYS_STATIC='1')
    image = 'native'
    target_key = args.target.upper().replace('-', '_')
    if upstream:
        image = args.image
        linker = linux_build.prepare(args.target, image)
    elif args.cross:
        cross_version = subprocess.check_output(['cross', '--version'], env=environment, text=True).splitlines()[0]
        expected_cross = runtime_info.pinned_tools()['CROSS_VERSION']
        if cross_version != f'cross {expected_cross}':
            parser.error(f'Cross {expected_cross} is required; found {cross_version}')
        supplied_image = bool(args.image)
        if not args.image:
            # The Windows GNU target uses a local Dockerfile in Cross.toml.
            # Build it explicitly to give the recorder an immutable image ID.
            dockerfile = ROOT / f'build_files/Dockerfile-{args.target}'
            if not dockerfile.is_file():
                parser.error('--image is required for this Cross target')
            tag = f'psonoci-sbom-builder:{args.target}'
            run(['docker', 'build', '--file', str(dockerfile), '--tag', tag, str(ROOT / 'build_files')])
            args.image = tag
        if supplied_image:
            run(['docker', 'pull', args.image])
        inspected = json.loads(subprocess.check_output(['docker', 'image', 'inspect', args.image], text=True))[0]
        image = next(iter(inspected.get('RepoDigests', [])), inspected['Id'])
        if environment.get('CROSS_REMOTE', '').lower() not in ('', '0', 'false'):
            args.image = prepare_remote_cross_image(args.target, image, environment)
            inspected = json.loads(subprocess.check_output(['docker', 'image', 'inspect', args.image], text=True))[0]
            image = inspected['Id']
        cross_image = image
        if not inspected.get('RepoDigests'):
            # BuildKit resolves FROM by repository/tag, not a bare daemon image
            # ID. Use a content-addressed local tag and retain the actual ID.
            cross_image = 'psonoci-sbom-builder:sha256-' + inspected['Id'].removeprefix('sha256:')
            run(['docker', 'tag', args.image, cross_image])
        environment[f'CROSS_TARGET_{target_key}_IMAGE'] = cross_image
        # Newer Cross versions normally copy only Cargo-declared artifacts
        # back from a remote daemon; the recorder's sidecars are also needed.
        environment['CROSS_REMOTE_COPY_FULL_TARGET_DIR'] = 'true'
        linker = args.linker or CROSS_LINKERS.get(args.target)
        if not linker:
            parser.error('this Cross target needs an explicit --linker')
    elif 'msvc' in args.target:
        linker = args.linker or msvc_environment(environment)
    elif 'windows-gnu' in args.target:
        linker = args.linker or shutil.which('gcc')
        if not linker:
            parser.error('MinGW GCC is required')
        machine = subprocess.check_output([linker, '-dumpmachine'], env=environment, text=True).strip()
        if 'mingw' not in machine:
            parser.error('Windows GNU builds require a MinGW GCC linker')
    else:
        key = f'CARGO_TARGET_{target_key}_LINKER'
        linker = args.linker or environment.get(key) or shutil.which('cc')
        if not linker:
            parser.error('linker driver not found')

    # Cross remote mode excludes Cargo cache directories when copying sources.
    # Keep the host recorder outside target/ so it reaches the build container.
    tools = ROOT / '.sbom-tools' / args.target
    tools.mkdir(parents=True, exist_ok=True)
    wrapper = tools / ('sbom-linker.exe' if os.name == 'nt' else 'sbom-linker')
    compile_env = environment | {'PSONOCI_SBOM_TARGET': args.target, 'PSONOCI_SBOM_LINKER': linker,
                                 'PSONOCI_SBOM_IMAGE': image, 'PSONOCI_CARGO_AUDITABLE_VERSION': auditable_version,
                                 'PSONOCI_OPENSSL_SOURCE': json.dumps(openssl_source, sort_keys=True)}
    command = ['rustc', '--edition=2024', str(ROOT / 'scripts/sbom-linker.rs'), '-o', str(wrapper)]
    if args.cross:
        if platform.system() != 'Linux' or platform.machine() not in ('x86_64', 'AMD64'):
            parser.error('Cross evidence capture currently requires a Linux x86_64 build host')
        # The recorder must also run in old Cross images with older glibc.
        if not upstream:
            run(['rustup', 'target', 'add', 'x86_64-unknown-linux-musl'])
        command += ['--target', 'x86_64-unknown-linux-musl']
    run(command, env=compile_env)
    release = ROOT / 'target' / args.target / 'release'
    capture = release / 'runtime-capture'
    evidence = release / 'psonoci.runtime.json'
    if capture.exists():
        shutil.rmtree(capture)
    evidence.unlink(missing_ok=True)
    binary = release / ('psonoci.exe' if 'windows' in args.target else 'psonoci')
    if upstream:
        binary.unlink(missing_ok=True)
        linux_build.build(args.target, image, wrapper, auditable, environment)
    else:
        builder = ['cross'] if args.cross else ['cargo', 'auditable']
        # Always relink: Cargo freshness does not know that capture files were removed.
        run(['cargo', 'clean', '--package', 'psonoci', '--target', args.target, '--release', '--target-dir', str(ROOT / 'target')], env=environment)
        linker_path = wrapper.relative_to(ROOT).as_posix() if args.cross else str(wrapper)
        run([*builder, 'rustc', '--locked', '--release', '--timings', '--bin', 'psonoci', '--target', args.target, '--target-dir', str(ROOT / 'target'),
             '--', '-C', f'linker={linker_path}'], env=environment)
    # Only expose the release sidecar once collection and enrichment succeed.
    pending = capture / evidence.name
    run([os.fspath(Path(os.sys.executable)), str(ROOT / 'scripts/runtime_evidence.py'),
         '--target', args.target, '--binary', str(binary), '--capture', str(capture), '--output', str(pending)])
    if upstream:
        linux_build.verify_evidence(json.loads(pending.read_text()), args.target, image, auditable_version)
    enrich_rust_runtime(args.target, pending, environment, target_installed=upstream)
    pending.replace(evidence)
    print(f'Runtime evidence: {evidence}')


if __name__ == '__main__':
    main()
