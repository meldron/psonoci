#!/usr/bin/env python3
"""Build psonoci and collect runtime evidence in the same build environment."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import linux_build
import runtime_evidence as runtime_info

ROOT = Path(__file__).resolve().parents[1]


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


def enrich_rust_runtime(target, evidence, environment, *, target_installed=False):
    if target not in runtime_info.RUST_RUNTIME_TARGETS:
        return
    # Verify the linked archives against the pinned distribution on the host.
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
    parser.add_argument('--cross', action='store_true', help='Use the pinned Linux image in Cross.toml')
    parser.add_argument('--image', help=argparse.SUPPRESS)
    parser.add_argument('--linker', help='Explicit real linker driver for native builds')
    args = parser.parse_args()
    environment = dict(os.environ)
    if args.cross and 'windows' in args.target:
        parser.error('Windows runtime evidence requires a native Windows build runner')
    # Accept only the previous CI argument during the provider rollout.
    # Image selection always comes from Cross.toml.
    if args.image and args.image != f'meldron/psonoci_builder:{args.target}':
        parser.error('Linux builder images are pinned in Cross.toml')
    auditable = None
    if args.cross:
        if args.linker:
            parser.error('the upstream image supplies the verified target linker')
        plugin = shutil.which('cargo-auditable')
        if not plugin:
            parser.error('cargo-auditable is required on PATH')
        auditable = Path(plugin).absolute()
    auditable_version = installed_auditable_version(environment, auditable)
    openssl_source = runtime_info.vendored_openssl_source(verify_checkout=True) if 'linux' in args.target else None
    target_key = args.target.upper().replace('-', '_')
    for key, value in environment.items():
        if key in ('OPENSSL_NO_VENDOR', target_key + '_OPENSSL_NO_VENDOR') and value != '0':
            parser.error(f'{key} disables the required vendored OpenSSL build')
        if key in ('OPENSSL_STATIC', target_key + '_OPENSSL_STATIC') and value == '0':
            parser.error(f'{key} disables the required static OpenSSL build')
    # aws-lc-sys can discover a system installation even without an explicit
    # path. Only attribute its vendored sources when building them statically.
    environment.update(AWS_LC_SYS_USE_SYSTEM='0', AWS_LC_SYS_STATIC='1')
    image = 'native'
    if args.cross:
        image, linker = linux_build.prepare(args.target)
        if args.image and args.target == 'armv7-unknown-linux-gnueabihf':
            # Pre-migration CI installs a plugin linked against newer host glibc.
            root = ROOT / '.sbom-tools' / 'compat'
            run(['cargo', 'install', '--locked', '--target', linux_build.STATIC_HOST, '--root',
                 str(root), 'cargo-auditable', '--version', auditable_version])
            auditable = root / 'bin/cargo-auditable'
            auditable_version = installed_auditable_version(environment, auditable)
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

    # Use the recorder only for the application link, leaving build scripts
    # and procedural macros on the normal host linker.
    tools = ROOT / '.sbom-tools' / args.target
    tools.mkdir(parents=True, exist_ok=True)
    wrapper = tools / ('sbom-linker.exe' if os.name == 'nt' else 'sbom-linker')
    compile_env = environment | {'PSONOCI_SBOM_TARGET': args.target, 'PSONOCI_SBOM_LINKER': linker,
                                 'PSONOCI_SBOM_IMAGE': image, 'PSONOCI_CARGO_AUDITABLE_VERSION': auditable_version,
                                 'PSONOCI_OPENSSL_SOURCE': json.dumps(openssl_source, sort_keys=True)}
    command = ['rustc', '--edition=2024', str(ROOT / 'scripts/sbom-linker.rs'), '-o', str(wrapper)]
    if args.cross:
        command += ['--target', linux_build.STATIC_HOST]
    run(command, env=compile_env)
    release = ROOT / 'target' / args.target / 'release'
    capture = release / 'runtime-capture'
    evidence = release / 'psonoci.runtime.json'
    if capture.exists():
        shutil.rmtree(capture)
    evidence.unlink(missing_ok=True)
    binary = release / ('psonoci.exe' if 'windows' in args.target else 'psonoci')
    if args.cross:
        binary.unlink(missing_ok=True)
        linux_build.build(args.target, image, wrapper, auditable, environment)
    else:
        # Always relink: Cargo freshness does not know that capture files were removed.
        run(['cargo', 'clean', '--package', 'psonoci', '--target', args.target, '--release', '--target-dir', str(ROOT / 'target')], env=environment)
        run(['cargo', 'auditable', 'rustc', '--locked', '--release', '--timings', '--bin', 'psonoci', '--target', args.target, '--target-dir', str(ROOT / 'target'),
             '--', '-C', f'linker={wrapper}'], env=environment)
    # Only expose the release sidecar once collection and enrichment succeed.
    pending = capture / evidence.name
    run([os.fspath(Path(os.sys.executable)), str(ROOT / 'scripts/runtime_evidence.py'),
         '--target', args.target, '--binary', str(binary), '--capture', str(capture), '--output', str(pending)])
    if args.cross:
        linux_build.verify_evidence(json.loads(pending.read_text()), args.target, image, auditable_version)
    enrich_rust_runtime(args.target, pending, environment, target_installed=args.cross)
    pending.replace(evidence)
    print(f'Runtime evidence: {evidence}')


if __name__ == '__main__':
    main()
