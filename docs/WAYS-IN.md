# Ways Into an iOS Device's Sandbox/Containers — Evaluated Catalog
(2026-12-19, position: Linux host + development cert, iPad 10th gen A14 on iOS 27.3 final 24C69)

## On-device app-sandbox escapes (an app gets out of its sandbox)

| Route | iOS range | Needs | Status on 27.3 | Source |
| --- | --- | --- | --- | --- |
| **hotd0g** (siriactionsd bookmark forgery) | 15.0–27.3 | normal app, **no App Group, no MHA identity** | ✅ VERIFIED on-device tonight (WQFiles, ~2000 folders granted) | lostfnm, 0-day |
| worse_query (App Group + MCM) | 26.0–26.7.2 / 27.2 | App Group entitlement | ❌ patched in 27.3b2 | forcequitOS |
| bad_query | ≤26.x | App Group | ❌ patched earlier | forcequitOS |
| MobileHouseArrest class 2/7 (CodeDirectory identity trick) | iOS 15–27 (unpatched AFAIK) | bundle+CD = `com.apple.mobile.MobileHouseArrest`, needs paid App ID registration (free = err 9400) | ✅ unpatched, needs paid profile | 0xjohnnydev MHA-PoC |
| MobileGestalt class 13 (MHA-PoC route 2) | tested iOS 27 beta 4 | any app + sandbox token; no MHA identity | ⬜ UNTESTED on 27.3 final — top makeshift-app test target | 0xjohnnydev MHA-PoC |
| CoreMedia fd leak (CVE-2026-112706) | 27.0.1 | exploit code | fixed in 27.2 (per Azozz) — dead on 27.3 | community |
| Mond (MCM bugs) | iOS 27 beta | app | status unverified on final | community |
| WebKit/PSB-class escapes | per-advisory | per-bug | n/a | — |

## Host-side access (from a paired computer)

| Route | Works on 27.3 | Gate | Verified tonight |
| --- | --- | --- | --- |
| house_arrest VendContainer (afcclient/ifuse) | ✅ for **developer-signed (`get-task-allow`)** apps only | App Store/system apps refused (`InstallationLookupFailed`); the plist key gates Documents view only | ✅ (FilzaSlop/WQFiles container round-trip) |
| **Backup extraction** (mobilebackup2 → Manifest.db) | ✅ ALL apps | none (unencrypted backup) | ✅ 39,470 files |
| ifuse FUSE mount (`--container`) | ✅ same gate as house_arrest | same | ✅ (FilzaSlop container mounted) |
| afc (Media partition) | ✅ | no app data | ✅ |
| file_relay | ❌ dead on modern iOS | — | — |
| AFC2 (root FS) | ❌ needs jailbreak | — | — |

## Kernel tier (for the full jailbreak)

| Bug | Live on 27.3? | Role |
| --- | --- | --- |
| IGMP UAF (community krwrite candidate) | ✅ **still live** (overnight diff: 27 igmp-area functions, zero logic changes in 24C69) | kernel WRITE |
| CVE-2026-112477 IOSurface UAF | ❌ fixed (IOSurface 403.1.3 in 24C69) | kernel READ on ≤27.2.1 |
| Terminus krw | n/a (27.0–27.2.1 only, unreleased) | kernel R/W |
| SPTM unguarded mutation paths (11+ incl. NEW sptm_remap_region_rnx in SPTM-820.60.12) | ✅ present | SPTM bypass (needs krw first; SmartIO silentIO recipe on the shelf) |
| SPTM guarded set | 5 functions, unchanged 27.2b3 → 27.3 | — |
| KFD / phyRW / Trigon / DarkSword | older builds | history |

## The makeshift-app play (this box, tonight)

Toolchain: L1ghtmann LLVM 11.1 (Linux) + iPhoneOS16.5 SDK (theos). Shim:
`Hotd0gShim.m` (GPL-3.0, Foundation + FileProvider, dlopens VoiceShortcuts /
LinkServices / LinkMetadata / WorkflowKit private frameworks at runtime).
Planned app behavior on launch:

1. `hd_connect()` — attach to `com.apple.siri.VoiceShortcuts.xpc`
2. `hd_photos_grant("/private/var/mobile/Containers/Data/Application")` — forged
   bookmark → PhotosFileProvider traversal → RW into every app's container
3. `hd_list()` + `hd_read()` samples → write an inventory to the app's own
   `Documents/` (host-readable via house_arrest — dev-signed)
4. (stretch) MobileGestalt class-13 test on 27.3 final — port from MHA-PoC

GPL-3.0 credit: Simon Münch (lostfnm) — Hotd0gShim used as published.
