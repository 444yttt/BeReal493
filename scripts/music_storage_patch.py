"""Keep native music-provider credentials in this app's permitted keychain.

The verified KeychainCredentialsStorageFactory singleton still passes the
original App Group to KeychainAccess. A re-signed app cannot use that foreign
group. Omit only this factory's explicit group: its service, accessibility,
credential keys and provider authentication rules stay intact. No Security API
is intercepted and no access to another application's items is granted.
"""
import hashlib
import struct


ORIGINAL_MAIN_SHA256 = 'd64203bfef02feb41680a43224762e8e5be2f9723e6f62924d8d5bfc2d1b2cd6'
# Mandatory input order: exact original -> authentication patch -> post-storage
# patch -> this patch -> load-command rebuilding/injection -> signing.
POST_PATCHED_MAIN_SHA256 = '3e30150364fd1e128a27b22b189950d7e859e8549210338b70e10dae108e6ed0'
FACTORY_CONTEXT_OFFSET = 0x93C1B4
FACTORY_CONTEXT_SIZE = 0x7C
ORIGINAL_CONTEXT_SHA256 = '8dbd1edcab7204a4f835dfcfe59a11eec2979c202fe74e0be33035273e7a343f'
PATCHED_CONTEXT_SHA256 = 'ef2ccca7f57b3353b587dafb84a8ccfe8a38c1975851377dceabdea8d3abc8ac'
# Safe instruction context for synthetic signed-delivery fixtures. These are
# instructions, not credentials, keychain values or an original IPA payload.
ORIGINAL_FACTORY_CONTEXT_BYTES = bytes.fromhex(
    'f44fbea9fd7b01a9fd430091000080d2c583fe97f40300aae85901f008412991'
    '088100d1e24c8ed2e2adaef202cec5f242a8ecf243aa8cd2238cadf20380fdf2'
    '010141b2400280d20000faf2304bfe97f40300aa200080528f4cfe97f30300aa'
    'e00314aabe7ba09408dd01d013f507f9fd7b41a9f44fc2a8c0035fd6')
PATCHES = (
    (0x93C1E4, bytes.fromhex('42a8ecf2'), bytes.fromhex('020080d2'), 'x2'),
    (0x93C1F0, bytes.fromhex('0380fdf2'), bytes.fromhex('030080d2'), 'x3'),
)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _check_arm64_main(data):
    _require(len(data) >= 32, 'Music storage input has no complete Mach-O header')
    magic, cpu, subtype, filetype, count, commands_size, _, _ = struct.unpack_from('<8I', data)
    _require((magic, cpu, subtype, filetype) == (0xFEEDFACF, 0x0100000C, 0, 2),
             'Music storage input must be the pinned ARM64 executable')
    end = 32 + commands_size
    _require(0 < count <= commands_size // 8 and end <= len(data),
             'Music storage input load commands are invalid')
    cursor, cryptids = 32, []
    for _ in range(count):
        _require(cursor + 8 <= end, 'Music storage load command is truncated')
        command, size = struct.unpack_from('<II', data, cursor)
        _require(size >= 8 and size % 4 == 0 and cursor + size <= end,
                 'Music storage load command size is invalid')
        if command in (0x21, 0x2C):
            _require(size >= (24 if command == 0x2C else 20),
                     'Music storage encryption command is truncated')
            cryptids.append(struct.unpack_from('<I', data, cursor + 16)[0])
        cursor += size
    _require(cursor == end, 'Music storage load command table differs from its size')
    _require(cryptids == [0], 'Music storage input must contain exactly one cryptid-zero command')


def _check_factory(data, *, patched):
    _require(isinstance(data, bytes), 'Music storage main input must be bytes')
    start, end = FACTORY_CONTEXT_OFFSET, FACTORY_CONTEXT_OFFSET + FACTORY_CONTEXT_SIZE
    _require(0 <= start < end <= len(data), 'Music storage factory context is missing')
    for offset, expected, replacement, _ in PATCHES:
        _require(len(expected) == len(replacement) == 4 and start <= offset <= end - 4,
                 'Music storage patch binding is invalid')
        _require(data[offset:offset + 4] == (replacement if patched else expected),
                 'Music storage argument writer differs from its pinned bytes')
    expected_digest = PATCHED_CONTEXT_SHA256 if patched else ORIGINAL_CONTEXT_SHA256
    _require(hashlib.sha256(data[start:end]).hexdigest() == expected_digest,
             'Music storage factory context differs from its pinned hash')


def patch_after_post_main(data: bytes) -> bytes:
    """Apply only after the mandatory authentication and post-storage patches."""
    _require(isinstance(data, bytes), 'Music storage main input must be bytes')
    _require(hashlib.sha256(data).hexdigest() == POST_PATCHED_MAIN_SHA256,
             'Music storage input SHA256 differs from the pinned main after authentication and post-storage patches')
    _check_arm64_main(data)
    _check_factory(data, patched=False)
    output = bytearray(data)
    for offset, _, replacement, _ in PATCHES:
        output[offset:offset + 4] = replacement
    result = bytes(output)
    _check_factory(result, patched=True)
    cursor = 0
    for offset, expected, _, _ in sorted(PATCHES):
        _require(data[cursor:offset] == result[cursor:offset],
                 'Music storage patch modified unrelated bytes')
        cursor = offset + len(expected)
    _require(len(result) == len(data) and data[cursor:] == result[cursor:],
             'Music storage patch modified unrelated bytes')
    return result


def verify_patched_main(data: bytes) -> None:
    """Bind the complete patched factory after injection/signing changes headers.

    The independent delivery verifier must separately require the existing auth
    and post-storage factories and validate the executable, profiles and code.
    """
    _check_factory(data, patched=True)


def public_receipt() -> dict:
    """Return independent mandatory evidence without credentials or keychain data."""
    return {
        'version': 1,
        'purpose': 'music_provider_credentials_storage_own_app_keychain',
        'policy': 'Omit the explicit foreign App Group only in the verified KeychainCredentialsStorageFactory singleton; use the permitted default app keychain group.',
        'original_main_sha256': ORIGINAL_MAIN_SHA256,
        'post_patched_input_main_sha256': POST_PATCHED_MAIN_SHA256,
        'architecture': 'ARM64',
        'original_cryptid': 0,
        'patch_instruction_count': len(PATCHES),
        'patch_span_bytes': sum(len(expected) for _, expected, _, _ in PATCHES),
        'patches': [
            {'file_offset': offset, 'expected_hex': expected.hex(),
             'replacement_hex': replacement.hex(), 'argument_register': register,
             'replacement_operation': 'mov ' + register + ', #0'}
            for offset, expected, replacement, register in PATCHES
        ],
        'factory_context': {
            'file_offset': FACTORY_CONTEXT_OFFSET, 'bytes': FACTORY_CONTEXT_SIZE,
            'original_sha256': ORIGINAL_CONTEXT_SHA256, 'patched_sha256': PATCHED_CONTEXT_SHA256,
        },
        'nil_encoding': 'Swift.Optional<String>.none: x2=0 and x3=0; the existing query builder omits kSecAttrAccessGroup.',
        'service_and_accessibility_preserved': True,
        'credential_keys_preserved': True,
        'security_api_interception': False,
        'foreign_keychain_access_granted': False,
        'provider_authentication_checks_bypassed': False,
    }
