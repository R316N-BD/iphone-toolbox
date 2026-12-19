#!/usr/bin/env python3
"""jb.py — jailbreak router for iphone-toolbox.

Asks the device what it is (live, over USB), then routes to the right
jailbreak from the kit arsenal. Default mode prints the plan only;
--go executes it.

Routes (chip from CPID in DFU/Recovery serial, else ChipID in normal mode):
  A5/S5L8940        -> checkm8a5 pipeline (a5_pwn) or Legacy-iOS-Kit
  A5R2/A5X (8942/8945) -> ipwndfu (LukeZGD py3 fork, alloc8)
  A6 (8950/8955)    -> socket.ipa / h3lix (iOS 8-10) via sideload+install
  A7-A11            -> checkm8: ipwndfu/gaster pwned DFU, palera1n (iOS 15+)
  A12/A13           -> usbliter8 (tethered, needs USB rig)
  A14+              -> no public kernel exploit on 27.x; hotd0g sandbox
                       escape (27.3, unpatched) if the device is unlocked
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
TOOL_ROOTS = [
    os.path.dirname(HERE),                       # repo-adjacent kit
    f"{HOME}/Downloads/ios-pwn-kit",
    f"{HOME}/Downloads/ios-kit",
]
IPWNDFU = [f"{r}/dispatch/ipwndfu" for r in TOOL_ROOTS]
GASTER = [f"{r}/dispatch/gaster/gaster" for r in TOOL_ROOTS]
CHIP_DB = [f"{r}/dispatch/chip_db.json" for r in TOOL_ROOTS]
PALERA1N = [f"{HOME}/Downloads/applera1n-main/device/Linux/palera1n"]
LEGACY_KIT = [f"{HOME}/Legacy-iOS-Kit.old", f"{HOME}/Downloads/Legacy-iOS-Kit.old"]

EXIT = {"OK": 0, "PLAN": 3, "NO_DEVICE": 14, "UNSUPPORTED": 15, "ERR": 2}


def first_existing(paths, dir_ok=False):
    for p in paths:
        if os.path.exists(p) and (os.path.isdir(p) if dir_ok else os.path.isfile(p)):
            return p
    return None


def _run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except FileNotFoundError:
        return 127, f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def live_facts():
    """Read device facts the same way acth does: usbmuxd first, irecovery fallback."""
    ip = first_existing([f"{HOME}/.local/bin/ideviceinfo", "/usr/bin/ideviceinfo"])
    if ip:
        rc, out = _run([ip, "-s"], timeout=20)
        if rc == 0:
            facts = {}
            for line in out.splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    facts[k.strip()] = v.strip()
            if facts.get("ProductType"):
                return facts, "normal"
    irec = first_existing([f"{HOME}/.local/bin/irecovery", "/usr/bin/irecovery"])
    if irec:
        rc, out = _run([irec, "-q"], timeout=20)
        facts = {}
        for line in out.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                facts[k.strip()] = v.strip()
        if facts.get("CPID"):
            facts["ChipID"] = int(str(facts.get("CPID","")).replace("0x",""), 16)
            return facts, "dfu/recovery"
    return {}, "none"


def chip_name(chip_id):
    cp = f"0x{int(chip_id):x}"
    db = first_existing(CHIP_DB)
    if db:
        try:
            d = json.load(open(db))
            e = d.get(cp)
            if e:
                return cp, e.get("name"), e.get("runner"), d
        except Exception:
            pass
    names = {0x8940: "A5", 0x8942: "A5R2", 0x8945: "A5X", 0x8950: "A6", 0x8955: "A6X",
             0x8960: "A7", 0x7000: "A8", 0x8000: "A9", 0x8010: "A10", 0x8015: "A11",
             0x8020: "A12", 0x8030: "A13", 0x8100: "A14", 0x8110: "A15", 0x8120: "A16"}
    return cp, names.get(chip_id), None, None


def plan(facts, mode):
    cp, chip, runner, db = chip_name(int(facts.get("ChipID", 0)) or 0x8940)
    ver = facts.get("ProductVersion", "?")
    lines = [f"device:   {facts.get('ProductType', '?')}  iOS {ver}  chip {chip or cp} (CPID {cp})",
             f"mode:     {mode}"]
    if not chip:
        lines += ["verdict:  UNSUPPORTED", "next:     chip not in the arsenal routing table"]
        return "\n".join(lines), EXIT["UNSUPPORTED"]
    steps = []
    if cp in ("0x8940",):
        fa = first_existing([f"{HOME}/Downloads/ios-pwn-kit/checkm8a5/full_auto.py",
                             f"{HOME}/Downloads/ios-kit/checkm8a5/full_auto.py"])
        steps = [f"1. enter DFU (guided combo — the only physical step)",
                 f"2. run: python3 {fa}   (DFU → a5_pwn → ramdisk → keybag → crack)",
                 f"   or: Legacy-iOS-Kit jailbreak menu"]
    elif cp in ("0x8942", "0x8945"):
        ip = first_existing(IPWNDFU, dir_ok=True)
        steps = [f"1. enter DFU (guided combo)",
                 f"2. run: python3 {ip}/ipwndfu -p   (checkm8 via LukeZGD py3 fork)"]
    elif cp in ("0x8950", "0x8955"):
        steps = ["1. iOS 8.4.1/10.3.x: sideload socket.ipa / h3lix (AppSync installed = no resigning)",
                 "2. or Legacy-iOS-Kit jailbreak menu (evasi0n/p0sixspwn-class for 7.x-9.x)"]
    elif cp in ("0x8960", "0x7000", "0x8000", "0x8010", "0x8015"):
        pal = first_existing(PALERA1N)
        steps = ["1. enter DFU (guided combo)",
                 f"2. palera1n: {pal or '(palera1n binary not found — install it)'} (iOS 15+)",
                 "3. older iOS: Legacy-iOS-Kit (ipwndfu/gaster pwned DFU + jailbreak menu)"]
    elif cp in ("0x8020", "0x8030"):
        steps = ["1. usbliter8 (tethered, RP2040 USB rig) — iOS up to 27.3b1 on iPhone 11-class",
                 "2. or tr4mpass-class session bypass <= 26.1 (no jailbreak needed)"]
    else:
        lines.append("verdict:  NO_PUBLIC_JB on 27.x for this chip (A14+; SEP holds passcode/activation)")
        if ver.startswith("27."):
            unlocked = facts.get("PasswordProtected") in ("false", False, None)
            lines += ["hack:       hotd0g sandbox escape (iOS 15-27.3, unpatched) — needs an UNLOCKED device"
                      + ("" if unlocked else " — currently passcode-locked, unlock it first"),
                      "            (gives other-app container read/write; no kernel/SEP — it is not a jailbreak)",
                      "assets:     27.3 kernelcache + SEP + dyld caches already extracted (extract_27.3/) —",
                      "            patchfinder-ready for the next kexploit; recon doc: ios-kit/27.3-crack-recon.md"]
        if ver.startswith(("15.", "16.", "17.", "18.", "26.")):
            lines.append("note:      keep this build — it may be the last exploitable one")
    verdict = "JAILBREAKABLE" if steps else "NO_PUBLIC_JB" if cp in ("0x8020","0x8030","0x8100","0x8101","0x8110","0x8120","0x8130","0x8140","0x8103") else "UNSUPPORTED"
    out = lines[:2] + [f"verdict:  {verdict}"]
    if steps:
        out += ["plan:"] + steps
    if not steps and cp in ("0x8020","0x8030","0x8100","0x8101","0x8110","0x8120","0x8130","0x8140","0x8103") and ver.startswith("27."):
        unlocked = facts.get("PasswordProtected") in ("false", False, None)
        out += ["hack:      hotd0g sandbox escape (iOS 15-27.3, unpatched) - needs an UNLOCKED device"
                + ("" if unlocked else " - currently passcode-locked, unlock it first"),
                "           (other-app container r/w only; not a kernel jailbreak)",
                "assets:    27.3 kernelcache + SEP + dyld caches extracted (extract_27.3/) - patchfinder-ready",
                "recon:     ios-kit/27.3-crack-recon.md",
                "watch:     Calif 'Chollima' - untethered demos on 27.0.1/27.1 + persistence into 27.2;",
                "           release reportedly targeted AFTER 27.3 (several chain bugs patched in 27.3 -",
                "           see Apple 150141: Esser CVE-2026-132508 + CVE-2026-145396 Secure Exclaves).",
                "           When a PoC drops, this route gains a runner automatically."]
    elif not steps:
        out += ["next:     route not built yet for this chip - see assets/jb sources"]
    return "\n".join(out), (EXIT["PLAN"] if steps else EXIT["UNSUPPORTED"])


def main():
    args = sys.argv[1:]
    go = "--go" in args
    facts, mode = live_facts()
    if not facts:
        print("verdict:  NO_DEVICE")
        print("next:     plug the device in (usbmuxd must see it)")
        return EXIT["NO_DEVICE"]
    text, code = plan(facts, mode)
    print(text)
    if go and "palera1n:" in text:
        pal = first_existing(PALERA1N)
        rc, out = _run([pal], timeout=1800)
        print(out)
        return rc
    return code


if __name__ == "__main__":
    sys.exit(main())
