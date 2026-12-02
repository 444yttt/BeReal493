# MusicKit automatic tokens: device distribution and errors

Public primary-source review, 2026-12-02. No account access, token generation, configuration change, CI run or device test was performed.

## Distribution conclusion

Apple's MusicAlbums sample tells developers to choose their team, create their own explicit App ID, enable its MusicKit App Service, and run the sample on a physical device from Xcode. It does not require creating an App Store Connect app record, uploading to the App Store, or using TestFlight first. Therefore, an assertion that automatic MusicKit tokens universally require App Store/TestFlight distribution is unsupported and conflicts with Apple's documented development workflow. [Apple sample](https://developer.apple.com/documentation/musickit/using-musickit-to-integrate-with-apple-music.md).

I found no primary Apple statement that separately guarantees or prohibits automatic developer-token generation for an Ad Hoc export. The reasonable inference is that a correctly signed physical-device build with the matching service-enabled App ID is the relevant supported configuration; the MusicKit service is not a code-signature entitlement. However, this inference is not empirical proof for the re-signed BeReal IPA or a sideloading tool that changes its bundle ID/team. Do not claim Ad Hoc itself is the cause, and do not switch distribution methods solely on this evidence.

Apple's current sample explicitly requires a physical device; the newer MusicKit sample also says it does not work in Simulator. Simulator UI tests cannot verify successful MusicKit authentication/catalog access. [MusicAlbums](https://developer.apple.com/documentation/musickit/using-musickit-to-integrate-with-apple-music.md), [2026 MusicKit sample](https://developer.apple.com/documentation/musickit/integrating-musickit-into-your-app).

## Configuration supported by Apple

For the actual installed root ID `com.ayato.bereal493`, use the correct developer team in Certificates, Identifiers & Profiles, open that explicit App ID, select **App Services**, enable **MusicKit**, and save. Preserve the already-correct `NSAppleMusicUsageDescription` and obtain genuine user permission through MusicAuthorization. Apple's automatic-token documentation associates the runtime service with the app's bundle ID. [Automatic token generation](https://developer.apple.com/documentation/musickit/using-automatic-token-generation-for-apple-music-api.md).

Apple DTS expressly states that MusicKit is an App Service tied to the App ID on Apple's servers, with no representation in the code signature. Adding `com.apple.developer.musickit`, `com.apple.developer.music-kit` or other guessed entitlement strings cannot perform this activation. Profile regeneration is not the service-activation mechanism. [Apple DTS: Determining if an entitlement is real](https://developer.apple.com/forums/thread/799000).

The service's current state for this user's actual installed ID remains unknown. These sources do not establish that it is disabled. Nor does enabling the delivered ID prove configuration for a subsequent Sideloadly/AltStore build using another identifier/team.

## Documented error distinctions

Apple publishes named `MusicTokenRequestError` cases:

| Case | Diagnostic implication |
| --- | --- |
| `developerTokenRequestFailed` | The app's developer-token fetch failed; inspect exact bundle identity/App Service configuration and the actual error. This case alone does not prove which setting failed. |
| `permissionDenied` | The user did not authorize access to Apple Music data. |
| `privacyAcknowledgementRequired` | The latest privacy policy needs acknowledgement. |
| `userNotSignedIn` | No Apple Music account is signed in. |
| `userTokenRequestFailed` | Music-user-token retrieval failed. |
| `userTokenRevoked` | Previously granted user access was revoked. |
| `unknown` | An unclassified failure; do not infer a specific capability problem. |

[Apple error enumeration](https://developer.apple.com/documentation/musickit/musictokenrequesterror.md).

Collecting the named error, or a sanitized NSError domain/code, would distinguish configuration and user-permission failures from catalog/network errors. Do not guess numeric mappings for private AMSErrorDomain/ICErrorDomain values, publish userInfo/token-bearing URLs, or turn denied authorization into an artificial success state.

## Practical next step

Establish the real failing stage first: permission sheet, authorized status, catalog load/search, or final attachment. For developer-token failure, check the actual installed bundle ID and its App Service through the authorized developer portal. For denied/revoked permission, use the genuine Settings/authorization flow. Preserve native service response and error semantics; do not replace genuine Apple Music credentials with another app's token.
