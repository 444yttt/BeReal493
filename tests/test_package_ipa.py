from contextlib import ExitStack
import hashlib
import importlib.util
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile

spec = importlib.util.spec_from_file_location('package_ipa', Path(__file__).parents[1] / 'scripts/package_ipa.py')
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


def image(payload_offset=512, encrypted=False):
    section = bytearray(80)
    section[:6] = b'__text'
    struct.pack_into('<QQI', section, 32, 0x100000000 + payload_offset, 8, payload_offset)
    segment = bytearray(72)
    struct.pack_into('<II', segment, 0, 0x19, 152)
    struct.pack_into('<I', segment, 64, 1)
    crypt = struct.pack('<6I', 0x2C, 24, payload_offset, 8, int(encrypted), 0)
    signature = struct.pack('<4I', 0x1D, 16, payload_offset + 8, 8)
    commands = bytes(segment + section) + crypt + signature
    header = struct.pack('<8I', 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(commands), 0, 0)
    return (header + commands).ljust(payload_offset, b'\0') + b'PAYLOAD!' + b'SIGNATURE'


class PackageTest(unittest.TestCase):
    def test_inject_preserves_payload_and_removes_signature(self):
        original = image()
        modified = module.rebuild(original, module.DYLIB_PATH)
        self.assertEqual(original[512:], modified[512:])
        commands, _ = module.load_commands(modified)
        self.assertFalse(any(c == 0x1D for c, r in commands))
        self.assertEqual(sum(c == 0xC for c, r in commands), 1)
        with self.assertRaises(ValueError): module.rebuild(modified, module.DYLIB_PATH)

    def test_rejects_encrypted_image(self):
        with self.assertRaises(ValueError): module.rebuild(image(encrypted=True), module.DYLIB_PATH)

    def test_rejects_insufficient_padding(self):
        with self.assertRaises(ValueError): module.rebuild(image(payload_offset=224), module.DYLIB_PATH)

    def test_rejects_nonzero_padding(self):
        original = bytearray(image()); original[225] = 1
        with self.assertRaises(ValueError): module.rebuild(bytes(original), module.DYLIB_PATH)


class CompletePackagePatchChainTest(unittest.TestCase):
    def setUp(self):
        self.scope = ExitStack()
        self.addCleanup(self.scope.close)
        self.root = Path(self.scope.enter_context(tempfile.TemporaryDirectory(prefix='bereal-package-fixture-')))
        self.source, self.library, self.output = [self.root / name for name in ('source.ipa', 'adapter.dylib', 'output.ipa')]
        raw = bytearray(image().ljust(1024, b'\0'))
        contracts = [(module.AUTH_PATCH, 512), (module.POST_STORAGE_PATCH, 640),
                     (module.MUSIC_STORAGE_PATCH, 768)]
        for contract, start in contracts:
            raw[start:start + contract.FACTORY_CONTEXT_SIZE] = contract.ORIGINAL_FACTORY_CONTEXT_BYTES
        self.original_main = bytes(raw)
        stage = bytes(raw)
        for index, (contract, start) in enumerate(contracts):
            # Reviewed final x2/x3 writers are at relative offsets 48/60 in
            # these three contexts. Specify writes independently of PATCHES.
            targets = ((start + 48, bytes.fromhex('42a8ecf2'), bytes.fromhex('020080d2'), 'x2'),
                       (start + 60, bytes.fromhex('0380fdf2'), bytes.fromhex('030080d2'), 'x3'))
            pin = ('ORIGINAL_MAIN_SHA256', 'AUTH_PATCHED_MAIN_SHA256', 'POST_PATCHED_MAIN_SHA256')[index]
            self.scope.enter_context(patch.multiple(contract, **{
                pin: hashlib.sha256(stage).hexdigest(), 'FACTORY_CONTEXT_OFFSET': start, 'PATCHES': targets}))
            updated = bytearray(stage)
            for offset, expected, replacement, _ in targets:
                self.assertEqual(updated[offset:offset + 4], expected)
                updated[offset:offset + 4] = replacement
            stage = bytes(updated)
        self.expected_main = module.rebuild(stage, module.DYLIB_PATH)
        info = {'CFBundleIdentifier': 'AlexisBarreyat.BeReal', 'CFBundleShortVersionString': '4.93.0',
                'CFBundleVersion': '23026', 'CFBundleExecutable': 'BeReal'}
        with zipfile.ZipFile(self.source, 'w') as archive:
            archive.writestr('Payload/BeReal.app/Info.plist', plistlib.dumps(info))
            archive.writestr('Payload/BeReal.app/BeReal', self.original_main)
            archive.writestr('Payload/BeReal.app/unchanged-resource', b'unchanged fixture resource')
            archive.writestr('Payload/BeReal.app/_CodeSignature/CodeResources', b'old resource signature')
            archive.writestr('Payload/BeReal.app/embedded.mobileprovision', b'old provisioning')
        self.scope.enter_context(patch.object(module, 'ORIGINAL_SHA256', hashlib.sha256(self.source.read_bytes()).hexdigest()))
        library = bytearray(image())
        struct.pack_into('<I', library, 12, 6)
        self.library.write_bytes(library)

    def test_packaged_zip_has_complete_three_patch_chain_and_mandatory_music_receipt(self):
        receipt = module.package(self.source, self.library, self.output)
        self.assertEqual(receipt['music_credentials_keychain_patch'], module.MUSIC_STORAGE_PATCH.public_receipt())
        self.assertEqual(receipt['auth_keychain_patch'], module.AUTH_PATCH.public_receipt())
        self.assertEqual(receipt['post_storage_keychain_patch'], module.POST_STORAGE_PATCH.public_receipt())
        self.assertEqual(receipt['sha256'], hashlib.sha256(self.output.read_bytes()).hexdigest())
        with zipfile.ZipFile(self.output) as archive:
            main = archive.read('Payload/BeReal.app/BeReal')
            self.assertEqual(main, self.expected_main)
            for contract in (module.AUTH_PATCH, module.POST_STORAGE_PATCH, module.MUSIC_STORAGE_PATCH):
                self.assertIsNone(contract.verify_patched_main(main))
            self.assertEqual(archive.read('Payload/BeReal.app/unchanged-resource'), b'unchanged fixture resource')
            self.assertNotIn('Payload/BeReal.app/_CodeSignature/CodeResources', archive.namelist())
            self.assertNotIn('Payload/BeReal.app/embedded.mobileprovision', archive.namelist())
            self.assertEqual(archive.read('Payload/BeReal.app/Frameworks/CameraRollAdapter.dylib'),
                             module.rebuild(self.library.read_bytes()))

    def test_omitted_music_patch_cannot_produce_a_verified_package(self):
        with patch.object(module.MUSIC_STORAGE_PATCH, 'patch_after_post_main', side_effect=lambda data: data), \
                self.assertRaisesRegex(ValueError, 'Music storage argument writer'):
            module.package(self.source, self.library, self.output)
