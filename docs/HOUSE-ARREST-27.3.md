# house_arrest on iOS 27.3 (24C69) — the UIFileSharingEnabled gate

Verified empirically on 2026-12-19 against an iPad 10th gen (iPad13,19, A14) running
iOS 27.3 final (24C69), from a Linux host with libimobiledevice 1.4.0 and
pymobiledevice3 11.x. The device was paired and trusted.

## Finding

On iOS 27.3, the lockdown `com.apple.mobile.house_arrest` service refuses
`VendContainer` and `VendDocuments` for apps that do **not** declare
`UIFileSharingEnabled` in their `Info.plist`, returning
`InstallationLookupFailed`:

* System apps (Settings `com.apple.Preferences`, Photos `com.apple.mobileslideshow`,
  FaceTime `com.apple.facetime`) — refused, both vend commands.
* App Store apps that don't declare the key (e.g. `com.everydollar.EveryDollar`) — refused.
* Any app that declares the key — works, both vend commands. Verified with
  FilzaSlop v1.2.0 (`app.corn9606.pomegranate7174`), which declares
  `UIFileSharingEnabled = true` in its Info.plist: container vended, listed,
  and a real file pulled out (`Library/Preferences/...`, 7,055 bytes).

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
