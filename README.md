# iphone-toolbox

**One app that fixes iPhones and iPads for normal people.** Plug the device in,
click the button that matches your problem. Works on Linux (`.deb`) and Windows
(`.exe`) — both are built automatically on every release by GitHub Actions.

## Supported versions

Works with iOS/iPadOS **4.1 through 27.3** — the full matrix (feature × version,
with evidence levels) is in [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).
Short version: check/pair/trust/activate/download works on everything; the
offline passcode crack works on **A5–A11 chips at any iOS version** (checkm8 is
unpatchable); record replay stops at iOS 26.2 (SEP nonce wall).

## Install

Grab the latest `.deb` (Linux) or `.exe` (Windows) from
[Releases → latest](https://github.com/R316N-BD/iphone-toolbox/releases/latest)
— both are built automatically on every tagged release.

## What it does (v1)

| Button | What happens |
|---|---|
| **Check my device** | Reads the device over USB and answers in plain language: which mode (normal / recovery / DFU), locked or unlocked, activated or not, trusted or not — and what to do next |
| **Trust this computer** | Pairs the device and walks the user through the "Trust" tap (with blind-tap instructions if the screen is broken) |
| **Fix activation** | Diagnoses why a device shows "activation required", runs the activation flow against Apple's servers, and archives the activation record for safekeeping |
| **Download firmware** | Pulls the right signed IPSW from Apple's CDN for the attached device, verifies its hash |
| **Save SHSH blobs** | Saves signing tickets while Apple still signs the firmware |
| **Stay on with lid closed / watch mode** | Device watcher: fires pipelines automatically (legacy devices) |

Legacy devices (A4–A11) additionally get the full offline pipeline: checkm8 →
SSH ramdisk → keybag → offline passcode crack.

## Architecture

```
toolbox/
  core/     device probe + triage, trust, activation, usb modes, ipsw, blobs
  gui/      local web UI (localhost:8437, opens in the browser on launch)
packaging/  deb control files, exe build spec
.github/    CI: tagged release -> .deb (linux) + .exe (windows runner)
```

- **Backend:** Python 3 (stdlib-first, `pymobiledevice3` for device services).
  The activation engine is `acth` (developed and hardware-tested in
  `~/Downloads/ios-kit/acth`); USB mode reading is `usb_diagnostics` (same tree).
- **GUI:** local web app, no server exposed beyond localhost, auto-opens browser.
- **Packaging:** `dpkg-deb` for the `.deb`; PyInstaller one-file for the `.exe`
  (built on a Windows runner so no Windows machine is needed).

## Status

Under active development. v1 targets: probe, trust, activation, IPSW
download/verify, SHSH save, watcher. Extraction/RE tooling ships in v2.

## Assets

- `assets/aprequests/` — 149 pre-built activation/TSS request templates
  (116 `ApRequest` + 33 `BbRequest`, `libauthinstall` format, placeholder ECID)
  covering ~58 legacy devices on iOS 4.1–9.3.5. Used by the legacy blob-save
  and activation-replay paths.
- `docs/ipswd-api-swagger.json` — the `ipswd` REST API spec (blacktop/ipsw
  daemon) kept as the reference for the v2 IPSW backend.

## Credits

Built on libimobiledevice, pymobiledevice3, blacktop/ipsw, tr4mpass research,
LukeZGD/Legacy-iOS-Kit, and the apfs-fuse LZBITMAP decoder.
