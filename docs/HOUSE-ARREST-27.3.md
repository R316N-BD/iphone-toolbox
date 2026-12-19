# house_arrest on iOS 27.3 (24C69) — the UIFileSharingEnabled gate

Verified empirically on 2026-12-19 against an iPad 10th gen (iPad13,19, A14) running
iOS 27.3 final (24C69), from a Linux host with libimobiledevice 1.4.0 and
pymobiledevice3 11.x. The device was paired and trusted.

## Finding (refined after further testing)

On iOS 27.3, the lockdown `com.apple.mobile.house_arrest` service refuses
`VendContainer` and `VendDocuments` for **App Store / production-signed apps**,
returning `InstallationLookupFailed`. Container access requires the target app
to be **developer-signed (`get-task-allow`)** — e.g. installed via Xcode or a
development profile from the same host.

Verified set on 24C69 (343 apps enumerated via installation_proxy):

* `Settings`, `Photos`, `FaceTime`, `EveryDollar` — refused (both vend commands).
* Obsidian, Acrobat, Beem, kDrive, JBL Headphones — **declare
  `UIFileSharingEnabled`** (confirmed via `ifuse --list-apps`) **and are still
  refused** → the plist key alone is *not* sufficient for VendContainer.
* FilzaSlop v1.2.0 (`app.corn9606.pomegranate7174`), development-signed on this
  host — container vended, listed, file pulled (7,055-byte preferences plist).

This matches long-standing behavior: libimobiledevice issue #193 (iOS 8.3 era)
already noted "VendContainer works for Xcode-pushed apps, disabled for
purchased apps", and the ifuse `--list-apps` switch (2016) exists to enumerate
the `UIFileSharingEnabled` set for the Documents view. `opendevice` documents
the iOS 27 form: container access = developer-signed apps (`get-task-allow`);
`UIFileSharingEnabled` additionally gates the Documents view.

Fallback for every other app: the backup service (`mobilebackup2`) reads all
containers with system privileges and is not subject to the gate.

afcclient 1.4.0 reproduces this with its built-in error text:

```
ERROR: InstallationLookupFailed
The App '...' is either not present on the device, or the 'UIFileSharingEnabled'
key is not set in its Info.plist. Starting with iOS 8.3 this key is mandatory...
```

Whether the same gate applies to earlier iOS 27.x builds is untested; on older
iOS majors VendContainer historically worked without the key. Apps installed
from this host without the key have not been tested separately from the
key-declaring app above.

## Practical consequences

* **Host-side container browsing ("iMazing-style") on 27.3 now requires the
  target app to declare `UIFileSharingEnabled`.** For apps you build/install
  yourself: add the key at packaging time and `afcclient --container <bundle>`
  / `house_arrest VendContainer` give full read/write container access.
* **For pre-installed apps the key cannot be added** (re-signing system apps
  breaks their Apple signature), so house_arrest is not a path into e.g.
  Settings or Photos on 27.3.

## Workaround that does work: backup extraction

The backup service (`mobilebackup2`) reads every app's container with system
privileges and is not subject to the gate. A `pymobiledevice3 backup2 backup`
of the test device produced 7.2 GB / 39,470 files, unencrypted, with the
standard iTunes format (Manifest.db + 256 hex buckets). Every app domain —
system and App Store alike — is then browsable/extractable on the host via
`Manifest.db` (domain + relativePath → hex fileID bucket path).

Tool: `toolbox/core/backup_extract.py`
(list-apps / list / extract / extract-app).

## Related on-device route (unchanged)

The on-device escape family (FilzaSlop / MobileHouseArrest-PoC class 2 and 7)
still requires the app to be signed with bundle identifier and CodeDirectory
identifier `com.apple.mobile.MobileHouseArrest`, which free Apple accounts
cannot register (developer API error 9400). Paid teams can register it or use
a wildcard profile. forcequitOS's `worse_query` escape (26.0–26.7.2 / 27.2)
was patched in 27.3 beta 2, so it does not apply to 24C69.
