"""Music credential-storage patch guards and optional exact-original regression."""
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


module = load_module('music_storage_patch', SCRIPTS / 'music_storage_patch.py')
# Independently specified reviewed instruction spans; tests must not derive the
# expected writes from the patcher's implementation.
CANONICAL_PATCHES = (
    (0x93C1E4, bytes.fromhex('42a8ecf2'), bytes.fromhex('020080d2'), 'x2'),
    (0x93C1F0, bytes.fromhex('0380fdf2'), bytes.fromhex('030080d2'), 'x3'),
)


class MusicStoragePatchTests(unittest.TestCase):
    def setUp(self):
        self.start, self.size = 128, 124
        self.targets = tuple((self.start + offset - 0x93C1B4, expected, replacement, register)
                             for offset, expected, replacement, register in CANONICAL_PATCHES)
        data = bytearray(384)
        struct.pack_into('<8I', data, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0)
        struct.pack_into('<6I', data, 32, 0x2C, 24, 0, 0, 0, 0)
        self.assertEqual(len(module.ORIGINAL_FACTORY_CONTEXT_BYTES), self.size)
        data[self.start:self.start + self.size] = module.ORIGINAL_FACTORY_CONTEXT_BYTES
        self.after_post = bytes(data)
        changed = bytearray(data)
        for offset, _, replacement, _ in self.targets:
            changed[offset:offset + 4] = replacement
        self.patched = bytes(changed)
        self.input_sha = hashlib.sha256(self.after_post).hexdigest()
        scope = patch.multiple(module, POST_PATCHED_MAIN_SHA256=self.input_sha,
                               FACTORY_CONTEXT_OFFSET=self.start, PATCHES=self.targets)
        scope.start()
        self.addCleanup(scope.stop)

    def test_exact_input_changes_only_two_final_group_argument_writers(self):
        before = bytes(self.after_post)
        result = module.patch_after_post_main(before)
        self.assertEqual(result, self.patched)
        self.assertEqual(before, self.after_post)
        self.assertEqual(len(result), len(before))
        allowed = {p for offset, _, _, _ in self.targets for p in range(offset, offset + 4)}
        self.assertTrue(all(before[p] == result[p] for p in range(len(before)) if p not in allowed))
        self.assertIsNone(module.verify_patched_main(result))

    def test_foreign_repeated_partial_and_tampered_inputs_fail_whole_main_pin(self):
        partial = bytearray(self.after_post)
        offset, _, replacement, _ = self.targets[0]
        partial[offset:offset + 4] = replacement
        tampered = bytearray(self.after_post)
        tampered[-1] ^= 1
        missing_prior_patch = bytearray(self.after_post)
        missing_prior_patch[96] = 1
        for candidate in (b'foreign bytes', bytes(missing_prior_patch), self.patched,
                          bytes(partial), bytes(tampered)):
            with self.subTest(digest=hashlib.sha256(candidate).hexdigest()), \
                    self.assertRaisesRegex(ValueError, 'SHA256'):
                module.patch_after_post_main(candidate)

    def test_mutable_input_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'must be bytes'):
            module.patch_after_post_main(bytearray(self.after_post))

    def test_writer_and_complete_factory_reject_tampering_despite_mocked_file_pin(self):
        for offset, expected_message in ((self.targets[0][0], 'argument writer'),
                                         (self.start + self.size - 4, 'factory context')):
            changed = bytearray(self.after_post)
            changed[offset] ^= 1
            with self.subTest(offset=offset), \
                    patch.object(module, 'POST_PATCHED_MAIN_SHA256', hashlib.sha256(changed).hexdigest()), \
                    self.assertRaisesRegex(ValueError, expected_message):
                module.patch_after_post_main(bytes(changed))

    def test_arm64_executable_and_cryptid_zero_identity_are_required(self):
        for offset, value in ((0, 0), (4, 7), (8, 2), (12, 6), (48, 1)):
            changed = bytearray(self.after_post)
            struct.pack_into('<I', changed, offset, value)
            with self.subTest(field=offset), \
                    patch.object(module, 'POST_PATCHED_MAIN_SHA256', hashlib.sha256(changed).hexdigest()), \
                    self.assertRaises(ValueError):
                module.patch_after_post_main(bytes(changed))

    def test_missing_duplicate_and_malformed_encryption_commands_fail(self):
        variants = []
        missing = bytearray(self.after_post)
        struct.pack_into('<I', missing, 32, 0x1B)
        variants.append(missing)
        duplicate = bytearray(self.after_post)
        struct.pack_into('<II', duplicate, 16, 2, 48)
        struct.pack_into('<6I', duplicate, 56, 0x2C, 24, 0, 0, 0, 0)
        variants.append(duplicate)
        malformed = bytearray(self.after_post)
        struct.pack_into('<I', malformed, 36, 4)
        variants.append(malformed)
        for changed in variants:
            with self.subTest(header=hashlib.sha256(changed[:80]).hexdigest()), \
                    patch.object(module, 'POST_PATCHED_MAIN_SHA256', hashlib.sha256(changed).hexdigest()), \
                    self.assertRaises(ValueError):
                module.patch_after_post_main(bytes(changed))

    def test_signed_verification_allows_header_and_signature_changes_outside_factory(self):
        changed = bytearray(self.patched)
        changed[16:20] = struct.pack('<I', 2)
        changed[-16:] = b'new-CMS-fixture!!'
        self.assertIsNone(module.verify_patched_main(bytes(changed)))
        with self.assertRaisesRegex(ValueError, 'SHA256'):
            module.patch_after_post_main(bytes(changed))

    def test_signed_verification_rejects_either_original_or_partial_writer(self):
        for offset, expected, _, register in self.targets:
            changed = bytearray(self.patched)
            changed[offset:offset + 4] = expected
            with self.subTest(register=register), self.assertRaisesRegex(ValueError, 'argument writer'):
                module.verify_patched_main(bytes(changed))
        with self.assertRaisesRegex(ValueError, 'argument writer'):
            module.verify_patched_main(self.after_post)

    def test_signed_verification_binds_complete_context_and_input_type(self):
        changed = bytearray(self.patched)
        changed[self.start + self.size - 4] ^= 1
        for candidate in (bytes(changed), self.patched[:self.start], bytearray(self.patched)):
            with self.subTest(type=type(candidate).__name__), self.assertRaises(ValueError):
                module.verify_patched_main(candidate)

    def test_receipt_is_independent_and_preserves_native_authentication_policy(self):
        receipt = module.public_receipt()
        self.assertEqual(receipt['post_patched_input_main_sha256'], self.input_sha)
        self.assertEqual(receipt['patch_instruction_count'], 2)
        self.assertEqual(receipt['patch_span_bytes'], 8)
        self.assertEqual(receipt['factory_context']['bytes'], self.size)
        for key in ('service_and_accessibility_preserved', 'credential_keys_preserved'):
            self.assertIs(receipt[key], True)
        for key in ('security_api_interception', 'foreign_keychain_access_granted',
                    'provider_authentication_checks_bypassed'):
            self.assertIs(receipt[key], False)
        snapshot = copy.deepcopy(receipt)
        receipt['patches'][0]['file_offset'] = -1
        self.assertEqual(module.public_receipt(), snapshot)


class MusicStorageContractTests(unittest.TestCase):
    def test_actual_contract_pins_reviewed_context_and_instruction_spans(self):
        self.assertEqual(module.FACTORY_CONTEXT_OFFSET, 0x93C1B4)
        self.assertEqual(module.FACTORY_CONTEXT_SIZE, 124)
        self.assertEqual(module.PATCHES, CANONICAL_PATCHES)
        self.assertEqual(module.POST_PATCHED_MAIN_SHA256,
                         '3e30150364fd1e128a27b22b189950d7e859e8549210338b70e10dae108e6ed0')
        self.assertEqual(hashlib.sha256(module.ORIGINAL_FACTORY_CONTEXT_BYTES).hexdigest(),
                         '8dbd1edcab7204a4f835dfcfe59a11eec2979c202fe74e0be33035273e7a343f')
        self.assertEqual(module.PATCHED_CONTEXT_SHA256,
                         'ef2ccca7f57b3353b587dafb84a8ccfe8a38c1975851377dceabdea8d3abc8ac')


class ExactOriginalMusicStoragePatchTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('BEREAL493_ORIGINAL_MAIN'), 'Exact original main path not supplied')
    def test_auth_then_post_then_music_preserves_existing_patches_and_every_other_byte(self):
        original = Path(os.environ['BEREAL493_ORIGINAL_MAIN']).read_bytes()
        self.assertEqual(hashlib.sha256(original).hexdigest(), module.ORIGINAL_MAIN_SHA256)
        auth = load_module('music_exact_auth_patch', SCRIPTS / 'auth_keychain_patch.py')
        post = load_module('music_exact_post_patch', SCRIPTS / 'post_storage_patch.py')
        after_auth = auth.patch_original_main(original)
        after_post = post.patch_after_auth_main(after_auth)
        self.assertEqual(hashlib.sha256(after_post).hexdigest(), module.POST_PATCHED_MAIN_SHA256)
        result = module.patch_after_post_main(after_post)
        for contract in (auth, post, module):
            contract.verify_patched_main(result)
        self.assertEqual(hashlib.sha256(result).hexdigest(),
                         '365ae1b88777e4fa800463a63e2cd128b3129b39ef5f98c1b5c02f5e2c04df75')
        cursor = 0
        for offset, expected, replacement, _ in CANONICAL_PATCHES:
            self.assertEqual(after_post[cursor:offset], result[cursor:offset])
            self.assertEqual(after_post[offset:offset + 4], expected)
            self.assertEqual(result[offset:offset + 4], replacement)
            cursor = offset + 4
        self.assertEqual(after_post[cursor:], result[cursor:])
        post_only = bytearray(original)
        for offset, _, replacement, _ in post.PATCHES:
            post_only[offset:offset + 4] = replacement
        for candidate in (original, after_auth, bytes(post_only), result):
            with self.subTest(digest=hashlib.sha256(candidate).hexdigest()), \
                    self.assertRaisesRegex(ValueError, 'SHA256'):
                module.patch_after_post_main(candidate)


if __name__ == '__main__':
    unittest.main()
