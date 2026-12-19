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
— both are built automatically on every tagged release. The `.deb` is a FAT
build: libimobiledevice / irecovery / usbmuxd binaries and libraries are
bundled, so the only dependency is `python3`.

Run from source instead:

```bash
git clone https://github.com/R316N-BD/iphone-toolbox.git
cd iphone-toolbox
python3 toolbox/gui_server.py        # opens http://127.0.0.1:8437 in your browser
```

## Features

| Button | Status | What happens |
|---|---|---|
| **Check my device** | ✅ working | Reads the device over USB and answers in plain language: which mode (normal / recovery / DFU), locked or unlocked, activated or not, trusted or not — and exactly what to do next |
| **USB mode** | ✅ working | Read-only USB-mode reader for the attached device, plus a log-file parser (`--from-log`) and a DFU/Recovery/lockout reference guide |
| **Trust this computer** | ✅ working | Pairs the device; tells you when to unlock and tap "Trust" (with blind-tap instructions if the screen is broken) |
| **Fix activation** | ✅ working | 5-verdict triage of the activation state, live activation flow against Apple's servers, per-device verdicts (including the 9900-IMEI baseband case and the iOS 26.2+ SEP wall) |
| **Archive activation record** | ✅ working | Saves the activation record + baseband ticket with signature verification, per-device, for future restore or replay |
| **Jailbreak** | ✅ working (router) | Chip-aware routing across the whole arsenal: A5 → checkm8a5 pipeline, A5R2/A5X → ipwndfu (LukeZGD py3 fork), A6 → socket.ipa/h3lix, A7–A11 → palera1n / pwned DFU + Legacy-iOS-Kit, A12/A13 → usbliter8, A14+ on 27.x → hotd0g sandbox escape + patchfinder-ready assets |
| **Download firmware** | 🔜 v1.1 | Pulls the right signed IPSW from Apple's CDN for the attached device, verifies its hash |
| **Save SHSH blobs** | 🔜 v1.1 | Saves signing tickets while Apple still signs the firmware (per-device templates for iOS 4.1–9.3.5 included) |
| **Watch mode** | 🔜 v1.2 | Background watcher: auto-identifies, auto-backs-up, auto-fires pipelines for legacy devices |

Legacy devices (A4–A11) additionally get the full offline pipeline: checkm8 →
SSH ramdisk → keybag → offline passcode crack.

## Privacy

- The GUI runs on **127.0.0.1 only** — nothing is exposed to your network.
- Nothing is sent anywhere except Apple's activation/firmware endpoints, and
  only when you click a button that needs it.
- No accounts, no telemetry, no logs uploaded.

## Architecture

```
toolbox/
  gui_server.py   local web UI (127.0.0.1:8437, opens in the browser on launch)
  core/acth.py    activation engine: probe/triage, pair, activate, capture, replay, stitch
  core/usbmodes.py  USB mode reader: snapshot, udevadm/journal log parser, guide
  core/backup_extract.py  iTunes-format backup browser: list/extract any app's
                  container data (works where house_arrest is gated on iOS 27)
packaging/        FAT .deb builder (vendored device binaries), .exe spec
docs/             compatibility matrix, ipswd API reference, device guides
assets/           149 legacy activation/TSS request templates (iOS 4.1–9.3.5)
```

- **Backend:** Python 3, stdlib-first; `pymobiledevice3` as the secondary
  device backend, libimobiledevice binaries bundled in the `.deb`.
- **Versioning:** single-sourced from the `VERSION` file; the deb filename and
  package metadata always match.
- **Packaging:** `dpkg-deb` for the `.deb` (FAT: only `python3` required);
  PyInstaller one-file `.exe` built on a Windows runner so no Windows machine
  is needed.

## Status

- **Hardware-verified live (2026-12-18):** full probe/triage flow on an iPad
  (iPadOS 27.3, 24C69) — pairing, protected-key reads, activation verdicts,
  record archive with RSA/SHA-1 signature verification; 13/13 selftests.
- **Release line:** `VERSION` = 1.0.22. First tagged release ships the
  `.deb` + `.exe` via CI.
- **Next:** IPSW download/verify button, SHSH blob save, restore-time
  activation hook, watch mode (v1.x) — then the extraction/RE toolset (v2).

## Assets

- `assets/aprequests/` — 149 pre-built activation/TSS request templates
  (116 `ApRequest` + 33 `BbRequest`, `libauthinstall` format, placeholder ECID)
  covering ~58 legacy devices on iOS 4.1–9.3.5. Used by the legacy blob-save
  and activation-replay paths.
- `docs/ipswd-api-swagger.json` — the `ipswd` REST API spec (blacktop/ipsw
  daemon) kept as the reference for the v2 IPSW backend.
- `docs/COMPATIBILITY.md` — the full iOS-version support matrix.

## Credits

Built on libimobiledevice, pymobiledevice3, blacktop/ipsw, tr4mpass research,
LukeZGD/Legacy-iOS-Kit, and the apfs-fuse LZBITMAP decoder.
