# Chollima — the Calif iOS 27 chain, reconstructed from the public record

Built 2026-12-19. Evidence: Apple advisories SA-149034 (iOS 27.0), SA-149230
(27.2), SA-150141 (27.3) + demo reports (MacRumors/Heise/Hexacon). Calif has
not published the chain itself; every step below is mapped to a CVE Apple
patched, with the researcher credited — so the map is the *shape* of the chain,
not their code.

## The chain (as the public record supports it)

| Stage | Bug (patched in) | Credit | Role in the chain |
|---|---|---|---|
| 1. Entry — crafted PDF | CVE-2026-112611 — CoreGraphics PDF parse, OOB write (in **27.2**) | Anna Groza (**Calif.io**) | the AirDrop'd PDF of the Nov demo: parser memory corruption in-process |
| 2. Root / sandbox exit | CVE-2026-112487 — **Storage daemon** symlink/path handling → **root privileges** (27.2) | Mas0nShi, jylab, Nosebeard Labs et al. | userspace root; the "app" becomes root |
| 3. KASLR defeat | CVE-2026-112665 — kernel memory **layout disclosure** (27.2) | — | slide/physmap base leak |
| 4. Kernel read | CVE-2026-113950 — font parse OOB write, kernel **memory disclosure** (27.2) | Stefan Esser (**Calif**), Substrate | read primitive |
| 5. Kernel write | CVE-2026-112549 / CVE-2026-112694 — kernel OOB **write** (27.2) | — | r/w established |
| 6. Persistence primitive | CVE-2026-112576 — **copy-on-write** memory integrity (27.2) | — | COW/physical-map manipulation = the classic untethered patch-persistence trick |
| 7. Exclaves/SPTM bypass | CVE-2026-145396 — Secure **Exclaves** kernel-memprot bypass, integer overflow (in **27.3**) | Stefan Esser (**Calif**) | lets kernel r/w survive the Exclaves memory-protection regime — the last piece; **patched in 27.3**, which is why the public release waits |

Apple's 27.0 advisory also credits `CVE-2026-65410: Calif.io in collaboration
with Claude and Anthropic Research` — their research pipeline is LLM-assisted
(and a mallory.ai report describes an unreleased OpenAI Astra model in their
Hexacon presentation).

## Corrections/additions (2026-12-19, chollima.dev + The Apple Wiki + FilzaSlop)

- **Demo device verified**: chollima.dev shows the terminal — `iPhone19,2`
  (iPhone 18 Pro), SoC **T8160**, Darwin 27.0.0 `xnu-13432.2.10~2/RELEASE_ARM64_T8160`,
  **iOS 27.0.1 (24A446)**, root SSH (port 2222, LAN), dpkg + bash installed.
- **First circumvention of MIE** (Memory Integrity Enforcement, the kernel
  protection Apple shipped with iPhone 17) — per The Apple Wiki. That is the
  headline capability, and it is *chip-and-OS-gated*: MIE exists only on the
  newest-generation SoCs, so this stage has no analogue on our A5–A14 drawer.
- **It is a tweak runner, not a classic jailbreak**: untether + sandbox escape +
  kernel exploit assembled into an environment running basic **WebAssembly
  tweaks** (demo: Gravity Lite). dpkg/bash shown in the SSH session.
- **Public Calif artifact — FilzaSlop** (`0xjohnnydev/FilzaSlop`, Johnny Franks
  of Calif — the TCC credit in SA-150141): sandbox escape / app-container
  access for iOS 18/26/27 via the `com.apple.mobile.MobileHouseArrest`
  bundle-ID + CodeDirectory identity trick; PoC repos: MobileHouseArrest-PoC,
  Geod-MCM-PoC, InstallCoordination-PoC, CFPrefsZeroFile-PoC. Unsigned IPA on
  the Releases page; free-account signing loses the MobileHouseArrest identity
  (error 9400/9401) — paid cert or LiveContainer guest needed.
- The fan repo `iPhone-18-and-iOS-27-jailbreak/.github` carries a
  `dyhuiying.com` "Download iPhone 18 Tools" button — unverified third-party
  download, treat as suspect (same class as the fake hotd0g checkers).

## What survives where

- **≤ 27.1**: all stages available → full untethered chain (their Oct/Nov demos)
- **27.2–27.2.1**: stages 1–4 patched; whatever they hold back must include a
  new entry + SPTM bypass (community: "SPTM bypass for ≤ 27.2b2 and lower")
- **27.3**: everything above patched, incl. the Exclaves bypass → no known
  public chain; our hotd0g sandbox escape remains the only unpatched 27.3
  primitive

## What we can execute (and what we did)

- Their chain needs a device on ≤ 27.1 — 27.0.1/27.1 are unsigned now, so
  neither the iPad 10th gen (27.3) nor any restorable device can run it. A
  device *already on* ≤ 27.1 that hasn't updated is the target class.
- **The 27.2.1 → 27.3 kernelcache diff** (running now, this box) shows exactly
  what Apple changed in the Exclaves/SPTM and Logging paths — i.e. where any
  future 27.3 bypass has to land. Results appended below when the diff lands.
- Our extracted 27.3 artifacts (kernelcache, SEP, DSC+symbols) are the
  patchfinder base for that hunt.

## Diff results (27.2.1 24B156 vs 27.3 24C69, iPhone14,7)

Run: `ipsw diff --allow-list __TEXT.__text` (ipsw v3.1.763 standalone). Report:
`~/Downloads/extract_27.3/kernel-diff-2721-273/` (regenerable via `scripts/extract-ipsw.sh --diff`).

**Build-level kernel diff (verified):**

| Component | 27.2.1 | 27.3 | Delta |
|---|---|---|---|
| com.apple.kernel (xnu) | xnu-13432.42.3, 20,903 fns | xnu-13432.62.1, 20,965 fns | **+62 functions** |
| AppleMobileFileIntegrity | 1171.40.9, 917 fns | 1171.60.2, 921 fns | +4 |
| AppleFirmwareKit | 743.40.4, 2,640 fns | 743.60.4, 2,634 fns | -6 |
| ExclavesAudioKext | 410.2.0 | 420.4.0 | -1 |
| kexts total | 264 | 264 | 0 added/removed, **33 updated** |

33 updated kexts include: **AppleMobileFileIntegrity**, **AppleSEPKeyStore**,
AppleSEPManager, AppleSEPCredentialManager, AppleFirmwareKit, ExclavesAudioKext,
apfs, IOSkywalkFamily, IOGPUFamily — the security-relevant cluster.

**The 27.3 kernel-side patch list (Apple SA-150141 JSON, authoritative):**

- Kernel (9): CVE-2026-132537 (Meta Red Team X), 145403, 132463, 132534,
  132460 (STAR Labs), 113926 (Team PAC/xia0o0o0o), 132439, 132416, 132409
  (Trail of Bits)
- Logging: CVE-2026-132508 (Stefan Esser, Calif) — race → kernel memory read
- Secure Exclaves: CVE-2026-145396 (Stefan Esser, Calif — the memprot bypass),
  CVE-2026-145402 + 145421 (Apple)

This list is the exact patch surface: a 27.3 bypass must be built from bugs
NOT on it, or from the hotd0g-class sandbox primitive (still unpatched).

**Tooling notes:** per-function name diff needs a KDK/symbol DB (the caches'
own `kernel symbolsets` export only KPI symbols — 6,210). Fuse mounts are
blocked in the agent's systemd scope (NoNewPrivileges) — apfs-fuse was built
from source anyway (`~/.local/bin/apfs-fuse`, libfuse3 3.16.2 self-built) and
works where a mount-capable session runs it.

## Watch status

- `jb.py` 27.3 branch now prints the Chollima watch automatically.
- Triggers to re-check: new Calif repo activity, Hexacon-class talks, X
  (@calif_io), Esser's channels.

## Cross-reference addendum (2026-12-19, later same day)

Cross-checking the 27.3 advisory (SA-150141) against Apple's 26.7.4 / macOS
Tahoe 26.7.4 / macOS Golden Gate 27.3 advisories (updated 2026-12-16) shows the
**same three Calif-credited CVEs patched across 26.7.4 as well**:

- CVE-2026-132508 (Logging) — macOS description confirms: **"a race condition
  was addressed with improved state handling"** → kernel memory read.
- CVE-2026-145396 (Secure Exclaves) — macOS description confirms: **"an
  attacker that has already achieved kernel code execution may be able to
  bypass kernel memory protections"** → the post-kernel-exec SPTM-class
  primitive. This phrasing makes the chain-role mapping explicit in Apple's
  own words.
- CVE-2026-145426 (AVEVideoEncoder) — OOB write → kernel memory write.

Implication: the chain's ingredients were **live since 26.x**, not 27-only —
which is consistent with Chollima's demos working across 27.0.1 and 27.1 and
persisting through updates: the bugs predate iOS 27 and were only closed in
27.2 (partial, per the 27.2b3 SPTM fix window) and 27.3 (kernel read/write
surfaces).

Also verified tonight (2026-12-19): hotd0g (lostfnm's 0-day sandbox escape,
15.0–27.3) works on iPadOS 27.3 final on hardware (iPad13,19, A14) via
WQFiles v0.9.74 — App Group OK, sandbox access tokens issued, ~2000 folders
granted. The escape layer of the chain is reproducible on the newest firmware
today; the kernel read/write and SPTM bypass layers remain the open frontier
on 27.3 (all public krw CVEs are patched in 27.3).
