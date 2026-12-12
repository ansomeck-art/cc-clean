"""Package-binding fixtures extract pure helpers, never import or start the app."""
import ast
import hashlib
import io
from pathlib import Path
import re
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / 'tests/smoke_packaged_macos.py'


class PackageBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(SOURCE.read_text())
        nodes = [node for node in cls.tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in {'image_sha256', 'validate_package_binding'}]
        namespace = dict(hashlib=hashlib, re=re)
        exec(compile(ast.Module(body=nodes, type_ignores=[]), 'package-binding-fixtures', 'exec'), namespace)
        cls.digest_image = staticmethod(namespace['image_sha256'])
        cls.binding = staticmethod(namespace['validate_package_binding'])

    def info(self, version='3.5.4', build='16'):
        return dict(CFBundleShortVersionString=version, CFBundleVersion=build)

    def test_matching_version_and_build_return_only_bound_string_metadata(self):
        info = self.info()
        before = dict(info)
        result = self.binding(info, '3.5.4', '16', 'a' * 64)
        self.assertEqual(result, dict(image_sha256='a' * 64, app_version='3.5.4', app_build='16',
                                      expected_version='3.5.4', expected_build='16'))
        self.assertTrue(all(type(value) is str for value in result.values()))
        self.assertEqual(info, before)

    def test_stale_version_and_stale_build_each_fail_before_the_app_can_run(self):
        for info in (self.info(version='3.5.3'), self.info(build='15')):
            with self.subTest(info=info), self.assertRaises(AssertionError):
                self.binding(info, '3.5.4', '16', 'a' * 64)

    def test_missing_or_wrong_type_bundle_metadata_is_rejected(self):
        for info in (None, [], {}, self.info(version=None), self.info(build=16),
                     self.info(version='PRIVATE-VERSION')):
            with self.subTest(kind=type(info).__name__):
                with self.assertRaises(AssertionError) as error:
                    self.binding(info, '3.5.4', '16', 'a' * 64)
                self.assertNotIn('PRIVATE', str(error.exception))

    def test_empty_or_invalid_expectations_cannot_weaken_version_validation(self):
        for version, build in (('', ''), (None, '16'), ('3.5.4', None), ('PRIVATE', '16'),
                               ('3.5.4', '16.0'), ('3.5.4', True), ('3.5.4', '')):
            with self.subTest(version=version, build=build), self.assertRaises(AssertionError):
                self.binding(self.info(version, build), version, build, 'a' * 64)

    def test_missing_or_malformed_image_digest_is_rejected(self):
        for digest in (None, '', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'PRIVATE'):
            with self.subTest(kind=type(digest).__name__), self.assertRaises(AssertionError):
                self.binding(self.info(), '3.5.4', '16', digest)

    def test_hash_is_bound_to_the_actual_selected_image_bytes(self):
        with tempfile.TemporaryDirectory(prefix='regionguard-package-binding-') as temporary:
            image = Path(temporary) / 'fixture.dmg'
            image.write_bytes(b'first-image')
            first = self.digest_image(image)
            self.assertEqual(first, hashlib.sha256(b'first-image').hexdigest())
            image.write_bytes(b'changed-image')
            self.assertNotEqual(self.digest_image(image), first)

    def test_large_image_hash_uses_bounded_reads(self):
        content = b'x' * (2 * 1024 * 1024 + 17)
        reads = []

        class Reader(io.BytesIO):
            def read(self, size=-1):
                reads.append(size)
                return super().read(size)

        class Image:
            def open(self, mode):
                self.mode = mode
                return Reader(content)

        image = Image()
        self.assertEqual(self.digest_image(image), hashlib.sha256(content).hexdigest())
        self.assertEqual(image.mode, 'rb')
        self.assertGreater(len(reads), 2)
        self.assertTrue(all(0 < size <= 1024 * 1024 for size in reads))

    def test_command_line_requires_explicit_expectations(self):
        required = set()
        for node in ast.walk(self.tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'add_argument' and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and any(keyword.arg == 'required' and isinstance(keyword.value, ast.Constant)
                            and keyword.value.value is True for keyword in node.keywords)):
                required.add(node.args[0].value)
        self.assertTrue({'--expected-version', '--expected-build'}.issubset(required))

    def test_real_smoke_consumer_validates_binding_before_launch_and_rechecks_image(self):
        main = next(node for node in self.tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
        bindings = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name) and node.func.id == 'validate_package_binding']
        launches = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and node.func.attr == 'Popen']
        self.assertEqual(len(bindings), 1)
        self.assertTrue(launches)
        self.assertLess(bindings[0].lineno, min(node.lineno for node in launches))
        hash_reads = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Name) and node.func.id == 'image_sha256']
        self.assertEqual(len(hash_reads), 2)
        self.assertGreater(max(node.lineno for node in hash_reads), max(node.lineno for node in launches))

    def test_original_nineteen_acceptance_booleans_are_preserved(self):
        expected = {'frozen_native_socket_library_loaded', 'https_decryption_retired',
                    'no_decryption_engine_bundled', 'no_certificate_or_client_activation',
                    'frozen_native_backends', 'frozen_telemetry_observer',
                    'multi_source_watch_declared_without_user_reads', 'zero_real_termination_signals',
                    'background_connections_without_scan_or_browser', 'readonly_mount', 'signed_bundle',
                    'external_runtime', 'duplicate_reused', 'prefs_api', 'lsui_element',
                    'isolated_state', 'protection_ui', 'connection_observer_stopped_with_monitor',
                    'normal_exit_no_listener'}
        observed = set()
        main = next(node for node in self.tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
        for node in ast.walk(main):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value is True:
                for target in node.targets:
                    if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and target.value.id == 'result':
                        if isinstance(target.slice, ast.Constant):
                            observed.add(target.slice.value)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == 'result'
                    and node.func.attr == 'update'):
                observed.update(keyword.arg for keyword in node.keywords
                                if isinstance(keyword.value, ast.Constant) and keyword.value.value is True)
        self.assertEqual(len(expected), 19)
        self.assertEqual(observed, expected | {'privacy_switches_match_source'})


if __name__ == '__main__':
    unittest.main()
