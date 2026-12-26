"""Offline AWS-LC provenance, graph and release-policy tests."""
import copy
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_sbom import ROOT, minimal_document, sbom
from test_sbom_runtime import ar, elf


class AwsLcTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.crate = root / 'registry/src/index/aws-lc-sys-0.1.0'
        self.archive = root / 'registry/cache/index/aws-lc-sys-0.1.0.crate'
        self.archive.parent.mkdir(parents=True)
        self.header = self.crate / 'aws-lc/include/openssl/base.h'
        self.header.parent.mkdir(parents=True)
        self.header.write_bytes(b'#define AWSLC_VERSION_NUMBER_STRING "2.3.4"\n')
        (self.crate / 'aws-lc/LICENSE').write_bytes(b'test license')
        manifest = self.crate / 'Cargo.toml'
        manifest.write_text('[package]\nname="aws-lc-sys"\nversion="0.1.0"\nlicense="ISC"\n'
                            '[package.metadata.aws-lc-sys]\ncommit-hash="' + 'c' * 40 + '"\n')
        with tarfile.open(self.archive, 'w:gz') as tar:
            tar.add(self.crate, arcname=self.crate.name)
        self.checksum = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.package = {
            'id': 'sys', 'name': 'aws-lc-sys', 'version': '0.1.0', 'license': 'ISC',
            'manifest_path': str(manifest), 'source': 'registry+https://github.com/rust-lang/crates.io-index',
            'repository': 'https://github.com/aws/aws-lc-rs',
            'targets': [{'name': 'aws_lc_sys', 'kind': ['lib']}],
        }
        (root / 'Cargo.lock').write_text('[[package]]\nname="aws-lc-sys"\nversion="0.1.0"\n'
                                        f'checksum="{self.checksum}"\n')
        (root / 'Cargo.toml').touch()
        pins = sbom.runtime_info.pinned_tools()
        self.args = SimpleNamespace(
            manifest_path=root / 'Cargo.toml', overrides=ROOT / 'sbom/overrides.json',
            binary=root / 'app', artifact=root / 'app.tar.gz', syft_input=root / 'syft.json',
            runtime_evidence=root / 'app.runtime.json', target='x86_64-unknown-linux-gnu',
            commit='a' * 40, release_version=None, artifact_url=None,
            cargo_auditable_version=pins['CARGO_AUDITABLE_VERSION'],
        )
        self.args.binary.write_bytes(elf())
        with tarfile.open(self.args.artifact, 'w:gz') as tar:
            tar.add(self.args.binary, arcname='app')
        doc = minimal_document(sbom.sha512(self.args.artifact), sbom.sha512(self.args.binary))
        self.evidence = json.loads(doc['metadata']['properties'][-1]['value'])
        self.evidence['cargoAuditableVersion'] = self.args.cargo_auditable_version
        self.evidence['inputs'].append({'path': '/release/deps/libaws_lc_sys-abcd.rlib', 'sha512': '3' * 128})
        self.evidence['cargoInputHashes'].append('3' * 128)
        self.evidence['buildPolicy'] = {'awsLcVendoredStatic': True}
        self.evidence['awsLc'] = {'version': '2.3.4', 'rlibSha512': '3' * 128}
        self.metadata = {
            'packages': [self.package, {'name': 'app', 'version': '1.0.0', 'id': 'app', 'license': 'MIT',
                                         'repository': 'https://example.test'}],
            'resolve': {'root': 'app', 'nodes': [{'id': 'app'}, {'id': 'sys'}]},
        }
        self.graph = {('app', '1.0.0'): {('aws-lc-sys', '0.1.0')}, ('aws-lc-sys', '0.1.0'): set()}
        self.args.syft_input.write_text(json.dumps({
            'bomFormat': 'CycloneDX', 'specVersion': '1.6',
            'metadata': {'tools': {'components': [{'name': 'syft', 'version': pins['SYFT_VERSION']}]}},
            'components': [
                {'name': p['name'], 'version': p['version'], 'bom-ref': p['id'],
                 'purl': sbom.purl('cargo', p['name'], p['version']),
                 'properties': [{'name': 'syft:package:foundBy', 'value': sbom.AUDITABLE_CATALOGER}]}
                for p in self.metadata['packages']
            ],
            'dependencies': [{'ref': 'app', 'dependsOn': ['sys']}],
        }))

    def generate(self):
        self.args.runtime_evidence.write_text(json.dumps(self.evidence))
        with patch.object(sbom, 'cargo_metadata', return_value=self.metadata), \
                patch.object(sbom, 'runtime_graph', return_value=self.graph):
            return sbom.generate(self.args)

    def test_linux_release_generation_requires_the_pinned_builder(self):
        target = 'x86_64-unknown-linux-musl'
        self.args.target = self.evidence['target'] = target
        musl = sbom.runtime_info.identity('musl', '1.2.5', 'https://musl.libc.org/', 'MIT')
        libc = {'path': '/rust/libc.a', 'sha512': '4' * 128}
        musl.update(delivery='bundled', evidence=[dict(libc, method='fixture')])
        self.evidence['components'].append(musl)
        self.evidence['inputs'].append(libc)

        repository = f'ghcr.io/cross-rs/{target}'
        pin = repository + '@sha256:' + 'a' * 64
        root = self.args.manifest_path.parent
        with patch('cross_toolchain.ROOT', root):
            config = root / 'Cross.toml'
            config.write_text(f'[target.{target}]\nimage = "{pin}"\n')
            for image in (None, 'native', repository + ':edge', repository + '@sha256:' + 'b' * 64):
                if image is None:
                    self.evidence.pop('builderImage', None)
                else:
                    self.evidence['builderImage'] = image
                with self.subTest(image=image), self.assertRaisesRegex(sbom.SbomError, 'builderImage'):
                    self.generate()

            self.evidence['builderImage'] = pin
            doc = self.generate()
            config.write_text(f'[target.{target}]\nimage = "{repository}:edge"\n')
            with self.assertRaisesRegex(sbom.SbomError, 'invalid Cross.toml'):
                self.generate()

            # A later pin update must not invalidate previously generated SBOMs.
            config.unlink()
            sbom.verify_release(doc, self.args.artifact)

    def test_native_version_source_license_and_dependency(self):
        doc = self.generate()
        sbom.verify_release(doc, self.args.artifact)
        native = next(c for c in doc['components'] if c['name'] == 'AWS-LC')
        self.assertEqual(native['purl'], 'pkg:generic/aws-lc@2.3.4')
        self.assertEqual(native['licenses'], [{'expression': 'ISC'}])
        source = json.loads(sbom.property_values(native, 'psonoci:runtime:source')[0])
        self.assertEqual(source['packageVersion'], '0.1.0')
        self.assertEqual(source['registryPackageSha256'], self.checksum)
        self.assertEqual(source['headerSha256'], hashlib.sha256(self.header.read_bytes()).hexdigest())
        self.assertEqual(source['licenseSha256'], hashlib.sha256(b'test license').hexdigest())
        self.assertEqual(source['commit'], 'c' * 40)
        self.assertIn({'ref': 'sys', 'dependsOn': [native['bom-ref']]}, doc['dependencies'])

    def test_no_aws_lc_when_package_is_only_in_metadata(self):
        self.graph = {('app', '1.0.0'): set()}
        self.evidence.pop('awsLc')
        self.evidence['inputs'].pop()
        self.evidence['cargoInputHashes'].clear()
        self.archive.unlink()
        doc = self.generate()
        self.assertFalse(any(c['name'] in ('AWS-LC', 'aws-lc-sys') for c in doc['components']))

    def test_reject_unverified_or_altered_sources(self):
        self.header.write_bytes(b'#define AWSLC_VERSION_NUMBER_STRING "9.9.9"')
        with self.assertRaisesRegex(sbom.SbomError, 'unpacked aws-lc-sys'):
            self.generate()
        self.archive.write_bytes(b'changed')
        with self.assertRaisesRegex(sbom.SbomError, 'Cargo.lock'):
            self.generate()
        self.archive.unlink()
        with self.assertRaisesRegex(sbom.SbomError, 'fetch the locked'):
            self.generate()

    def test_reject_missing_or_overridden_build_policy(self):
        for policy in ({}, {'awsLcVendoredStatic': False}):
            self.evidence['buildPolicy'] = policy
            with self.assertRaisesRegex(sbom.runtime_info.EvidenceError, 'static vendored'):
                self.generate()

    def test_reject_inconsistent_link_evidence(self):
        self.evidence['awsLc']['version'] = '2.3.5'
        with self.assertRaisesRegex(sbom.SbomError, 'locked source header'):
            self.generate()
        self.evidence['awsLc']['rlibSha512'] = '0' * 128
        with self.assertRaisesRegex(sbom.runtime_info.EvidenceError, 'linked aws-lc-sys'):
            self.generate()
        self.evidence.pop('awsLc')
        self.evidence['inputs'].pop()
        self.evidence['cargoInputHashes'].clear()
        with self.assertRaisesRegex(sbom.SbomError, 'link evidence disagree'):
            self.generate()

    def test_reject_modified_release_inventory(self):
        original = self.generate()
        for change in ('license', 'source', 'edge', 'version', 'remove'):
            doc = copy.deepcopy(original)
            native = next(c for c in doc['components'] if c['name'] == 'AWS-LC')
            if change == 'license':
                native['licenses'][0]['expression'] = 'MIT'
            elif change == 'source':
                native['properties'][-1]['value'] = '{}'
            elif change == 'edge':
                next(d for d in doc['dependencies'] if d['ref'] == 'sys')['dependsOn'].clear()
            elif change == 'version':
                native['version'] = '0.1.0'
            else:
                doc['components'].remove(native)
            with self.subTest(change=change), self.assertRaisesRegex(sbom.SbomError, 'AWS-LC'):
                sbom.validate_document(doc)

    def test_native_banner_must_be_unambiguous_and_non_fips(self):
        version = sbom.runtime_info.aws_lc_version
        banner = b'AWS-LC 2.3.4\0'
        compatibility = b'OpenSSL 1.1.1 (compatible; AWS-LC 2.3.4)\0'
        self.assertEqual(version(ar('crypto.o', compatibility + banner + banner)), '2.3.4')
        for data in (compatibility, banner + b'AWS-LC 2.3.5\0', b'AWS-LC FIPS 2.3.4\0'):
            with self.assertRaises(sbom.runtime_info.EvidenceError):
                version(ar('crypto.o', data))
