# Concrete MusicKit activation path for the owned re-signed App ID

Current observed MusicKit service state: **unknown**. This agent performed public-source research and prepared a GET-only CI probe; it did not initialize credentials, query Apple account state, log in, run CI or mutate Apple.

## Supported runtime configuration

Apple's automatic-token documentation identifies MusicKit as a runtime App Service associated with the app bundle identifier, enabled in the explicit App ID editor. It is not a code-signature entitlement. The actual delivered ID is `com.ayato.bereal493`; a differently re-signed installation needs matching service configuration for its actual ID. The original BeReal ID's service is not inherited simply because its executable was re-signed. [Automatic developer tokens](https://developer.apple.com/documentation/musickit/using-automatic-token-generation-for-apple-music-api.md), [Apple MusicKit App Service](https://developer.apple.com/help/account/services/musickit/).

Apple's MusicAlbums sample instructs direct physical-device testing from Xcode after configuring an explicit App ID and enabling MusicKit. Thus App Store/TestFlight distribution is not a universal prerequisite for automatic MusicKit tokens. An explicit guarantee/prohibition for the exact Ad Hoc scenario was not found; do not invent an Ad Hoc-only limitation. Simulator checks cannot establish catalog/token success. See the separately saved `musickit-adhoc-review.md` and [Apple's sample instructions](https://developer.apple.com/documentation/musickit/using-musickit-to-integrate-with-apple-music.md).

## Existing pinned Fastlane provides a concrete API candidate

The existing authorized provisioning worker pins Fastlane2.241.0. That exact release contains these primary implementation sources:

- [`BundleIdCapability` types](https://github.com/fastlane/fastlane/blob/2.241.0/spaceship/lib/spaceship/connect_api/models/bundle_id_capability.rb), blob `a4bae5d6fc12482c99dadf25b213b3bb4ce7dd6d`: `MUSIC_KIT` is explicitly listed among App Services. Its `is_type?` handles JWT responses using `capabilityType` and web-session responses with the service suffix in the resource ID.
- [`BundleId` capability methods](https://github.com/fastlane/fastlane/blob/2.241.0/spaceship/lib/spaceship/connect_api/models/bundle_id.rb), blob `312ba65b4c4d11d9c2e99d0565bb4db988217f1f`: list current capabilities, create a missing service, update an existing record.
- [Provisioning API methods](https://github.com/fastlane/fastlane/blob/2.241.0/spaceship/lib/spaceship/connect_api/provisioning/provisioning.rb), blob `150965f0edd8ed1113d8b34a04ce31c3303851c9`: exact list/create request paths and schema.
- [`APIClient` JWT host](https://github.com/fastlane/fastlane/blob/2.241.0/spaceship/lib/spaceship/connect_api/api_client.rb): API-key clients use `api.appstoreconnect.apple.com`; Apple-ID/cookie clients use the Developer Portal service-account transport. JWT initialization does not need an Apple-ID login session.

The older public Apple `CapabilityType` documentation omits MusicKit; that omission alone cannot rule out the concrete API route used by the pinned library. The prepared first step remains **GET-only**, so it can establish what this team's Apple API actually returns before any service change is considered. A failed API request is not proof of current service state.

## Narrow CI sequence

1. Within authorized Y3POSClient CI, initialize the existing `prepare-ci-profile.py` helper's JWT using only the existing ASC API key variables. Keep its key file at0600 in a temporary CI directory; decode no distribution P12 or signing private key.
2. GET `/v1/bundleIds?filter[identifier]=com.ayato.bereal493`, filter exact identifiers locally, and require one compatible `IOS` or `UNIVERSAL` registration. Do not select a prefix-matching app or a new App ID.
3. GET `/v1/bundleIds/{verified-root-resource-id}/bundleIdCapabilities`. Record `MUSIC_KIT` presence/count and only explicit boolean enabled values; discard all opaque IDs and arbitrary settings from public output.
4. If a MusicKit record exists, do not replace or mutate other capabilities. Inspect its configuration evidence and the actual user error before choosing any change.
5. **Only if the parent authorizes the next concrete step after readback**, a sole MusicKit-create request can use the pinned library's schema below, followed by a fresh GET readback. This request is not implemented in the current probe.

```json
{
  "data": {
    "type": "bundleIdCapabilities",
    "attributes": {"capabilityType": "MUSIC_KIT", "settings": []},
    "relationships": {
      "bundleId": {"data": {"type": "bundleIds", "id": "VERIFIED_ROOT_RESOURCE_ID"}}
    }
  }
}
```

Candidate method/path: `POST https://api.appstoreconnect.apple.com/v1/bundleIdCapabilities`. It changes only this own App ID's service; it does not create another App ID, certificate or profile, and does not replace the capability array. Actual Apple acceptance has not yet been tested. A400 unsupported-type/403 permission response must remain a specific API limitation; do not loop through guessed capability names or fall back to fake entitlement/token changes.

## Portal fallback if the scoped API path is unavailable

Use the already selected signing team in Apple Developer → Certificates, Identifiers & Profiles → Identifiers. Open the **existing** `com.ayato.bereal493` App ID, open **App Services**, enable **MusicKit**, then save/confirm the change. Do not add an app ID or replace its other services. Apple documents editing an existing App ID or creating one; this task already has the exact owned registration, so only editing that registration is relevant. This UI requires an authorized Developer Portal session; old conversation credentials/session cannot be assumed available or reused as a current session. The parent decides whether the API result requires user action. [Apple's exact setup steps](https://developer.apple.com/documentation/musickit/using-automatic-token-generation-for-apple-music-api.md).

Runtime-service activation should not be confused with profile entitlement changes. There is no legitimate reason to insert guessed `com.apple.developer.musickit`, `music-user-token` or `media-library` grants into the signed app. Apple DTS explicitly explains the App Service/code-signature distinction. [Apple DTS discussion](https://developer.apple.com/forums/thread/784114).

## Prepared read-only files and validation

Prepared only in `/workspace/Y3POSClient-r5-diag`:

- `scripts/bereal-music-access.py`
- `.github/workflows/bereal-music-access.yml`
- `Tests/test_bereal_music_access.py`

The workflow is fixed to `codex/bereal-music-access-20261202`. Its script rejects all non-GET methods, request bodies, off-host URLs, unfiltered registrations and unrelated capability endpoints. Only exact registration counts, compatible platform, MusicKit presence/count, optional enabled booleans and sanitized HTTP status are saved to `bereal-music-public/music-access.json`. The output explicitly separates configuration evidence from an actual MusicKit request test. Eight offline scope/sanitization tests, Python compilation and `git diff --check` passed. No Git publication or CI run was performed by this agent.
