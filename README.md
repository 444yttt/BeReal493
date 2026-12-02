# BeReal 4.93.0 camera-roll adapter

R5 is signed and formally independently verified: RealMoji gallery capture, a scoped Spotify credential-storage repair, preserved OAuth callbacks and avoidance of visible music-search inputs. The exact-source UIKit74/58 gate, Site version 15 deployment and complete owner-private HTTPS verification passed. **Apple Music has not been restored:** the successful owned-App-ID API readback still lists zero MusicKit capability records after the activation returned HTTP 409; the requested manual App Services action is pending. [Download the verified R5 IPA](https://bereal493-apple-auth.a-yt.chatgpt.site/?v=9c3738034f63). The R4 links below are historical. User download and physical-device behavior remain unknown.

## Current R5 status

Product source `1aaf588a0e30f0802580f22a2745a1e9be9e227a` produced a 140249233-byte IPA, SHA256 `9c3738034f635dbe8dcc958086af3a14e2f5e6870ded0e27dc1f1d3e8c99dcf6`. Signing `8a292141f1530194c1104716598a10f58ac4e3dd` / run `46904175134` succeeded. Formal checks passed 90 Mach-O signatures, five profiles for one device, six executable modes, all three native storage-factory contexts and preserved OAuth URL types. Actual-native comparison passed 57 ranges and all 51634628 text bytes except the six authorized writers. Local full tests: 151/no skips and post-pin focused crypto 33 + signer 24 tests passed. These establish the artifact, not release completion or physical-device behavior.

The final source adds three text-input overlap cases beyond baseline e356's 71/55 UIKit result. Exact-source Intel run `46905825439`/job `143547591667` passed all 74 assertions across 58 unique checks; the independent artifact check also verified the exact check set and multiplicities. The workflow checks out and proves exact source `1aaf588a0e30f0802580f22a2745a1e9be9e227a`; an earlier Simulator launch timeout and externally cancelled queued retry do not count as a passed source gate.

The user reports Apple Music produces no permission prompt, Spotify cannot link and R4 was externally re-signed. MusicKit configuration belongs to the actual installed signing identity; an external re-sign can change that identity. The manual configuration step is Apple Developer → existing `com.ayato.bereal493` → App Services → MusicKit → Save. No fake entitlement, authorization success or borrowed token is used. The Spotify storage repair is a separate fix and does not enable Apple Music. R5 installation, launch, music access, RealMoji registration/sending and posting remain untested.

R5 Site version 15 deployed successfully at `2026-12-02T15:02:55.306453Z`, from Site source `700ddc16f69f24cd6bec8c642fc94a4720bdc634`, in the existing sole-owner project. Complete HTTPS verification passed at `2026-12-02T15:06:08.860786Z`: all 140249233 bytes matched the signed SHA256, the R5 landing filename/hash and attachment headers matched, ranges/416 checks passed, and unauthorized/invalid/forged requests returned 401 before and after the owner download. Final link sending is false in this pre-final snapshot; user receipt remains unknown. Source evidence is retained in `ci-handoff/r5-source-verification.json`; see `HANDOFF_CODEX.md` and `ci-handoff/r5-investigation.json` for the deployment IDs, complete HTTPS evidence and remaining Apple Music limitation. The unrelated stale-source version 14 failure is historical.

The adapter replaces capture images with two user-selected camera-roll photos. R4 repairs native post-allowance storage for the re-signed app, addressing the reported missing additional-post plus control. The prior R4 artifact was signed and fully verified over owner-private HTTPS; its historical page may now serve R5. Real-device behavior remains unverified.

## Previous R4 verified delivery (historical snapshot)

R4 source `0e1f94e1f7bbf5bf05d5fe1f1197d382acdc1a6b` is signed and formal independent verification passed. The IPA is 140244174 bytes, SHA256 `c1759fc9853fcbe724a9041c4101affce99848d21c9302bbd79adba0532cb589`. The existing owner-private Site now serves R4, and complete HTTPS verification matched every byte and the signed hash. [The verified download page](https://bereal493-apple-auth.a-yt.chatgpt.site/?v=c1759fc9853f) is prepared for the final reply; user download and device behavior remain unconfirmed.

Source CI `46022786258`/job `140586404788` passed 36 UIKit assertions/28 unique checks; it ran 124 Python tests with two skips. The root-local run with the exact original passed all 124 without skips. Canonical helper pins are at `2b767399e6f3734fd87791f35efe7a79471ff5f4`; Y3 `edf4c69f1e405aca77921f62a26d920b8b7f50d7`, signing run `46023681789`/job `140589477308`, produced recipient-encrypted artifact `15211570699`. Formal checks passed 90 Mach-O files/slices, five exact profiles for the same one device, six executable modes, primary certificate and both keychain factory contexts. Independent actual signed-byte checks also verified 40 native ranges and the complete 51634628-byte native text section, with only the four authorized auth/post argument writers changed; see [the final native-byte evidence](ci-handoff/r4-native-final-bytes.json).

The exact BeReal 4.93.0/build 23026 original was recovered and hash-verified. Static analysis traced the server-provided remaining-post count into a native keychain wrapper whose separate singleton still requested the original developer's unavailable group. Read errors return its default 0, and native eligibility controls the extra card's plus glyph and enabled state. R4 changes only the singleton's two explicit group arguments, allowing the app's own permitted keychain to retain the native allowance. The same singleton also stores the stable device ID. Native server quotas, timing checks and UI gates remain in use. See [the storage dataflow](ci-handoff/post-storage-dataflow.md) and [verification evidence](ci-handoff/post-storage-evidence.json).

Site version 13 deployed successfully at `2026-11-27T15:29:37.681275+00:00`. The full download, landing filename/hash, attachment length/cache/no-sniff headers, 206/416 ranges and HEAD behavior passed. Access remains limited to one owner; R4 unauthorized, invalid-token, forged-identity and cache-negative checks returned 401. Safe delivery proofs are `ci-handoff/r4-site-publication.json` and `ci-handoff/r4-https-delivery-verification.json`. The proof's false link-sent flag records its pre-reply timestamp; it does not indicate a failed download check.

The repair has not been confirmed on the user's device and does not guarantee a server-granted additional post. Missing APNs/original App Group rights remain separate limitations; this change does not restore push or widgets. Delivery acceptance is a verified signed IPA; installation and live posting are not required acceptance tests.

## Previous R3 delivery

R3 signed IPA is formally independently verified and complete HTTPS/landing verification passed. The [historical R3 download page; Site now serves R4](https://bereal493-apple-auth.a-yt.chatgpt.site/?v=382387cfe49e) was handed off; user download/device confirmation is absent. Signed source `91f13c2c783086a3a0c8f0997fe6e2e9c59657b0` passed UIKit gate `38763871232`/job `116521891001` on iOS Simulator SDK/runtime 18.5. Helper BeReal `0caf98fb29cd5be4da82ed2640d50e38f76d12c8` and Y3 `1ac5dd4da29c36cbce38c46ef58b0ded196d6b08` use the canonical signer/verifier from that source; signing run `38764019319` succeeded. Local Y3 checks passed 22 resign and 12 access-diagnostic tests (34 total). Final-source 91 UIKit CI passed 36/36 assertions/28 unique checks on iOS Simulator 18.5, including same-process restoration, pair/ImageIO and ARM64 checks. macOS ran 109 Python tests with one pre-existing OpenSSL-3 skip and no failures. Safe UI receipts: `ci-handoff/r3-ui-lifecycle-result.json`, `ci-handoff/r3-ui-artifact-verification.json`. R3 artifact `11988120311` contains the encrypted signed delivery; IPA is 140244155 bytes, SHA256 `382387cfe49eeec2b3af8954adc2b0ff8bc30181ab7db6fc5f19101467a511e4`. Independent 90-signature/five-profile/six-executable/auth-context checks passed, and signed dylib inspection found the new classes/label. Safe records: `ci-handoff/r3-signed-verification.json`, `ci-handoff/r3-signed-delivery-validation.json`, `ci-handoff/r3-adapter-ui-evidence.json`. Do not use R2 hashes or receipts as proof for R3.

R3 staging deployed to existing owner-private Site version 12 (source `3d4aa093df1920fda700c28488275169e710adcd`, deployment `appgdep_6ad0f89f2c348191837a6eb84ebaf853`) at `2026-10-15T16:03:45.474256Z`; owner policy, seven transferred parts and seven Site tests passed. Alias `BeReal493-CameraRoll-R3-SIGNED-382387cfe49e.ipa` is saved and rehashed. The complete live HTTPS/landing check passed: all 140244155 bytes/SHA256, attachment HEAD/filename, cross-part/unsatisfiable ranges and access/cache rejection checks. Safe proof is `ci-handoff/r3-https-delivery-verification.json`, 2214 bytes, SHA256 `e69029a9f5f315e73b15d533ee2a7a86b1bb61213e0cdc9eb9c8b8f973306544`. The R3 link was handed off in the prior final reply; older false flags are historical pre-handoff snapshots, and user download/device confirmation remains absent.

The delivery acceptance condition is a verified signed IPA. Real-device installation and live posting are not required acceptance tests. Initial R1 installation, launch and image injection succeeded according to the user after external re-signing; R2 download/device confirmation and all R3 runtime improvements remain unconfirmed. The current first-post report is user evidence; its installed revision/signature and repaired additional-post behavior have not been independently verified.

## Previous R2 delivery

- File: `BeReal493-CameraRoll-R2-SIGNED-ca5d073c1bbd.ipa`, 140233684 bytes.
- SHA256: `ca5d073c1bbd2aaabff8ea6956b2ab85f344d51249912981cac9f89d97d2364b`.
- [Historical R2 handoff URL; Site now serves R4](https://bereal493-apple-auth.a-yt.chatgpt.site/?v=ca5d073c1bbd); its links were presented in the prior final reply. Link handoff does not prove user download or device testing. The old URL is a historical record; current R2 file availability is not asserted.
- Source `8e4394e016639fd7e941148796ea0af38d1e8ad0`; signing CI `38525572234` succeeded. Independent validation passed 90 Mach-O CMS/page/special hashes, five exact profiles for the same registered device, executable modes and the patched auth factory. Complete HTTPS download matched the IPA hash.
- Safe receipts: `ci-handoff/r2-signed-verification.json`, `ci-handoff/r2-signed-delivery-validation.json` and `ci-handoff/r2-https-delivery-verification.json`.

The older unsigned package/build is historical. The project has progressed through actual signing and verified delivery; it is not limited to that unsigned prototype.

## Select photos

R5 controls, covered by the passing controlled UIKit harness; physical-device behavior is unverified:

1. Tap the floating control and choose `投稿用：写真2枚` or `RealMoji用：写真1枚`.
2. For a post, confirm back/front assignment; for RealMoji, confirm the single image.
3. Use the application's normal shutter in the corresponding native camera. Selection does not submit anything automatically.
4. Choose `選択を解除` to disarm either selection. Each selection has its own three-minute arming deadline; only a matched RealMoji capture claims its single image.

Historical R4 controls:

1. Open the app and use the floating `写真を選択` control.
2. Select exactly two images. Confirm the back/front previews and swap them if needed.
3. Choose `次の撮影に使う`, open BeReal's camera screen and use its normal shutter.
4. Inspect the resulting draft. Any submission uses the app's own controls; the adapter never posts automatically.
5. Long-press the floating control to cancel a prepared pair. A pair expires after three minutes and clears after both camera roles read their replacement data.

R3 keeps the control in a dedicated scene overlay and passes touches outside it through to the app. It refreshes layout/host changes, handles picker/assignment cancellation and loading/presentation deadlines, and restores the control after background transitions. These implementation properties passed the final-source UIKit harness; real-device BeReal validation remains unconfirmed, not a claim that the reported issue is empirically resolved.

## Integration and evidence

`CameraRollAdapter.m` intercepts public `AVCapturePhotoOutput` capture entry points and checks two delegate classes verified in the exact original: `CameraKitData.PhotoCaptureDelegate` and `Camera.CameraPhotoCaptureProcessor`. Callback ABI is checked at runtime. The actual camera position determines front/back assignment; unsupported paths keep native behavior.

R5 also matches the exact metadata-verified legacy RealMoji delegate class and `RealMojiCaptureData.SimpleCamera`. Its single-image state is separate from pair capture: a matched capture claims an immutable image, the legacy delegate receives inverse EXIF-5 pixels and SimpleCamera receives upright JPEG. This has not been validated by registering or sending a RealMoji on a device.

Each posting capture snapshots the selected pair using the capture settings' unique ID. Replacement data is associated with the real AVCapturePhoto; its concrete `fileDataRepresentation` implementation returns that data only for tagged photos. The original app continues its capture/draft/upload processing. R2 adds inverse EXIF-5 pixel compensation only for the verified front processor, leaving rear-camera and separate CameraKit routes unchanged.

R5 packaging applies three separate guarded eight-byte factory patches in order: authentication-token storage, native LocalStorage post allowance, then music credentials. Each omits an unavailable original access-group argument so the app uses its own permitted default keychain. The music factory patch addresses Spotify credential persistence; it does not configure Apple Music. Packaging, signing receipts and independent verification require all three complete factory contexts and six authorized argument writers. Historical R4 applies only the first two patches. No Security API interception or foreign keychain grant is used. Other native executable bytes remain intact apart from documented packaging changes. See `CAPTURE_CONTRACT.md` and the safe evidence in `ci-handoff/`.

The old `Tweak.m` picker-only prototype remains for provenance and is not the active adapter.

## Signing and privacy

Existing Y3POSClient assets were reused inside the authorized signing CI to sign nested code with matching scoped Ad Hoc profiles. Private keys and Apple credentials remain in CI. The plaintext original IPA, signed IPA and binary delivery parts are absent from the public source repository. Download delivery uses the existing owner-private Site; it is not a public app Release.

Original input: BeReal 4.93.0 build 23026, `AlexisBarreyat.BeReal`, minimum iOS 17.0, SHA256 `e7d77665740c61f2b0d6eae21cb6052acd2add364db3f6b5fc9ef9198ac31cbc`. The exact original has been recovered for R4. Initial adapter/input provenance `1f749cd1b2433d2a32694d5c91849d22f84f429f` and historical encrypted recovery records are documented in `HANDOFF_CODEX.md`; expired artifacts and older local paths are not assumed available.

## Reproduce and verification boundary

```sh
python3 -m unittest discover -s tests -v
# macOS CI compiles the adapter and runs native tests.
# This command creates an unsigned intermediate, not a signed deliverable:
python3 scripts/package_ipa.py original.ipa CameraRollAdapter.dylib BeReal493-CameraRoll-UNSIGNED.ipa
```

Source/native checks, actual signing, independent signature/profile checks and complete HTTPS hash verification are distinct stages. R2 passed these stages and its links were handed off. R3 passed signing, independent checks, final-source UIKit CI and complete HTTPS verification, and its link was handed off. The historical R4 milestone has 124 passing local Python tests, passing source/native CI, a signed IPA and formal independent signed-file checks. Owner-private HTTPS publication and complete download verification passed; the verified R4 page is prepared for the final reply. Draft appearance, runtime button recovery, orientation, login persistence, upload acceptance, notification/widget behavior and live posting must not be inferred from static or signing checks.
