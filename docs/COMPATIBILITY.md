# Compatibility matrix — which iOS versions the toolbox works with

Evidence levels used here (nothing is claimed above its evidence):

- **[LIVE]** — verified on real hardware in this project
- **[P]** — verified at protocol level (code path + protocol record; matches how
  Apple's own tools / tr4mpass / libimobiledevice behave on that version)
- **[E]** — expected but not yet exercised (no matching device attached yet)

## Feature × iOS version

| Feature | 2.x–4.x | 5.x–6.x | 7.x–9.x | 10.x–12.x | 13.x–15.x | 16.x–26.1 | 26.2–27.2 | 27.3+ |
|---|---|---|---|---|---|---|---|---|
| Check my device (probe/triage) | P | P | P | P | P | P | P | **LIVE** (27.3) |
| Trust / pair | P | P¹ | P | **LIVE**² | P | P | P | **LIVE** (27.3) |
| Fix activation (in-process, live) | E | E | P | P | P | P | P | P |
| Replay a captured record | E | P | P | P | P | P | ✗³ | ✗³ |
| Capture / archive record | E | P | P | P | P | P | P | **LIVE**⁴ (structure) |
| USB mode reader (DFU/Rec/normal) | P | P | P | P | P | P | P | **LIVE** (27.3) |
| SHSH / activation-request save | P⁵ | P⁵ | P⁵ | P | P | P | P | P |
| Offline crack pipeline (legacy) | ✗⁶ | ✗⁶ | P | P | P | P | ✗ | ✗ |

¹ iOS ≤ 6 shows **no Trust dialog** — pairing completes on unlock (handled: triage tells the user to just unlock).
² LIVE on the drawer pipeline's trust flow; 27.3 pairing was LIVE-tested 2026-12-18.
³ 26.2+ binds activation state/nonce into the SEP — replaying a captured record is refused; triage reports the wall.
⁴ Record parsing + RSA/SHA-1 signature verification + archive format verified against a real 2026 capture; live capture of a *new* record needs an unactivated device.
⁵ 149 pre-built `libauthinstall` request templates ship in `assets/aprequests/` for iOS 4.1–9.3.5 devices (iPhone 1,2→8,4; iPad 1,1→6,8; iPod 2,1→7,1).
⁶ iOS 5–6.1.6 devices need the A4-era pipeline (p0sixspwn-class); planned, not wired.

## Chip × path (device-side ceilings — these never change with iOS version)

| Chip | BootROM entry | What the toolbox can do on ANY iOS version |
|---|---|---|
| A5–A11 | **checkm8** [LIVE on A5] | everything: pwned DFU, ramdisk, keybag, offline crack, activation fixes |
| A12/A13 | usbliter8 [P] | pwned-DFU-class work via RP2040 rig; tr4mpass session bypass ≤ 26.1 |
| A14+ | none public [P] | probe/pair/trust/activate/download/blobs; activation replay dead on 26.2+; **no offline crack on any version** |

## Version-specific code paths already built into the core

- **TLS 1.0 minimum** for the activation/lockdown TLS session — iOS 9 negotiates
  TLS 1.0; modern hosts default to TLS 1.2+ and would fail without this.
- **OpenStep plist parsing** — AccountToken blobs on iOS ≤ 10 are OpenStep-format,
  not XML; the parser handles both.
- **usbmuxd v2 framing** — this host's usbmuxd RSTs classic framing; the client
  speaks v2 with classic fallback.
- **Post-pairing rehandshake** — a lockdown session opened before pairing stays
  unprivileged; sessions are opened after pairing and retried once.
- **26.2+ SEP nonce wall** is a distinct triage verdict, not a crash.
- iOS ≤ 6: no Trust dialog (unlock-only pairing), stated in the triage output.

## Test rigs available (what we can LIVE-verify, and against what)

| Device | iOS | Verifies rows |
|---|---|---|
| iPad 10th gen cellular (iPad13,19) | **27.3 (24C69)** [LIVE 2026-12-18] | 27.3 column |
| iPhone 4S (iPhone4,1) | 9.3.6 | 7.x–9.x column + A5 crack pipeline |
| iPhone 5 (iPhone5,2) | 10.3.4 | 10.x–12.x column; SIM-insertion activation workaround |
| iPad (iPhone5,3-class, A6) | 10.3.4 | 10.x–12.x column |
| iPod touch 4G (iPod4,1) | 6.1.6 [LIVE: jailbroken] | 5.x–6.x column |

## Bottom line

- **Every iOS version from 4.1 through 27.3** has a defined, evidence-backed
  support level for the v1 feature set; the only version-gated *failure* is
  record replay on 26.2+ (by design, SEP), and the only untested-at-runtime rows
  are marked `[E]` pending plugging in the matching drawer device.
- Newer ≠ more supported: the offline crack works on **A5–A11 at any iOS
  version**, and on **nothing newer until a public exploit appears**.
