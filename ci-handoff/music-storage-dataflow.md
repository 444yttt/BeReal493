# BeReal 4.93.0 music-provider credential storage after re-signing

The signed R4 contains a separate, unpatched `KeychainCredentialsStorageFactory`
singleton. It requests the original `group.BeReal` keychain access group, which
the scoped re-signing rights do not grant. Spotify uses this concrete factory to
persist `Spotify.AuthStore.credentials`; native read errors return no credentials
and credential-write errors lead to the native login-failure result.

This is distinct from the R2 authentication-token factory and R4 LocalStorage
quota/stable-device factory. The scoped repair omits only this third factory's
explicit access-group arguments so its existing query builder uses the app's
permitted default keychain. Service, accessibility, credential keys and provider
authentication checks are preserved.

## Exact original and delivered evidence

- Original Main SHA256:
  `d64203bfef02feb41680a43224762e8e5be2f9723e6f62924d8d5bfc2d1b2cd6`.
- Actual signed R4 IPA SHA256:
  `c1759fc9853fcbe724a9041c4101affce99848d21c9302bbd79adba0532cb589`.
- `verify_music_storage.py` passed 64 assertions on these bytes, metadata,
  ARM64 instructions and the actual root XML keychain rights.
- The complete 124-byte defective factory remains unchanged in signed R4.
  Six complete examined native functions also match the exact original.

## Concrete dependency and storage path

| Verified link | Relative/file offset |
| --- | --- |
| `KeychainCredentialsStorageFactory` type descriptor | `0x3570938` |
| `CredentialsStorageFactory` protocol descriptor | `0x356f54c` |
| Concrete protocol conformance | `0x3299570` |
| Concrete factory witness table | `0x3d9c6b8` |
| Witness make slot -> thunk -> generic make | `0x3d9c6c0` -> `0x93c7b0` -> `0x93c720` |
| Actual CoreMusic container constructors supply factory as x2 | `0x858270`/`0x85827c`, `0x858520`/`0x85852c` |
| Music manager initializes Spotify credential key through factory | `0x8fc988`..`0x8fc9f0` |
| Generic factory obtains singleton | `0x93c764` -> `0x93c6b8` |
| Singleton once initializer | `0x93c1b4`..`0x93c230` |
| Keychain service | `com.bereal.BRMusic` |
| Keychain initializer consumes explicit group | `0x93c200` -> `0x8ceec0` |
| Accessibility setting remains native value 1 | `0x93c208`..`0x93c20c` |
| Storage getter calls native Keychain read | `0x93c374` -> `0x8d0178` |
| Read-error branch creates Optional.none | `0x93c378`, `0x93c398`..`0x93c3a0` |
| Storage setter calls native Keychain write | `0x93c5ac` -> `0x8d1a98` |
| Spotify login stores credentials through storage witness | `0x8f0788` |
| Store error takes native failure result | `0x8f078c` -> `0x8f07c4` (`w0=0`) |
| Only successful store path sets published authenticated=true | `0x8f0824`..`0x8f0848` |

The conformance checks resolve both type and protocol from relative metadata,
then bind the make witness slot and both real DI constructor paths. This is
stronger than identifying nearby strings alone.

## Guarded repair contract

Input order is exact original -> existing authentication patch -> existing
post-storage patch -> music-storage patch -> load-command rebuilding -> signing.

- Required after-auth-and-post Main SHA256:
  `3e30150364fd1e128a27b22b189950d7e859e8549210338b70e10dae108e6ed0`.
- Complete factory context: offset `0x93c1b4`, size 124 bytes; original SHA256
  `8dbd1edcab7204a4f835dfcfe59a11eec2979c202fe74e0be33035273e7a343f`.
- Final x2 argument writer `0x93c1e4`: `42a8ecf2` -> `020080d2`
  (`mov x2,#0`).
- Final x3 argument writer `0x93c1f0`: `0380fdf2` -> `030080d2`
  (`mov x3,#0`).
- Patched complete context SHA256:
  `ef2ccca7f57b3353b587dafb84a8ccfe8a38c1975851377dceabdea8d3abc8ac`.
- Main after all three guarded patches SHA256:
  `365ae1b88777e4fa800463a63e2cd128b3129b39ef5f98c1b5c02f5e2c04df75`.

The new module and its 12 focused tests passed with the exact original supplied.
Independent review separately reconstructed the two writes, decoded both new
instructions, checked preservation outside their spans, and rejected signed R4
as a patch input and as a supposedly already-patched delivery.

## OAuth and Apple Music boundaries

The actual Spotify ASWebAuthenticationSession callback scheme is `bere.al`,
constructed as a Swift small String in both native session factories at
`0x8f2090`..`0x8f20a0` and `0x8f2398`..`0x8f23a8`. That scheme remains registered
in signed R4. Its login URL is the existing configured server URL plus
`/music/spotify/login`. The separately removed `AlexisBarreyat.BeReal` callback
alias is not the verified Spotify callback cause.

Apple Music follows a different native flow. The examined factory creates a
plain URLRequest and `MusicDataRequest(urlRequest:)`, then uses MusicKit response,
catalog/search and authorization APIs. No custom developer-token or token-provider
override import was found in Main. Twenty assertions and five complete original
vs R4 function comparisons support the default automatic MusicKit path. Neither
original nor R4 has a MusicKit-specific XML entitlement, so guessing an added
entitlement is unsupported. Re-signed bundle MusicKit App Service configuration
and runtime authorization require separate investigation.

No user account, available server state, actual device flow or live post was
tested. This repair does not bypass provider authentication or establish remote
service availability. Apple Music restoration must not be claimed from this
Spotify credential-storage correction alone.
