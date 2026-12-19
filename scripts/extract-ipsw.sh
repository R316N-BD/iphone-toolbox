#!/usr/bin/env bash
# extract-ipsw.sh — the proven one-shot 27.x extraction pipeline.
#
# Regenerates a full extraction tree from an IPSW: kernelcache, SEP, DeviceTree,
# iBoot, BuildManifest, restore ramdisks (IM4P + raw APFS), AEA-decrypted
# AppOS/SystemOS cryptexes, the complete dyld_shared_cache set (including the
# LZBITMAP-compressed .dyldlinkedit/.symbols via lzbdec2), and ipsw info dumps.
#
# Usage:  extract-ipsw.sh <file.ipsw> [outdir]
#         extract-ipsw.sh --diff <old.ipsw> <new.ipsw>   # kernel text diff too
#
# Needs: ipsw (blacktop, standalone binary), 7z, g++; TMPDIR must have room
# for the decrypted cryptex (~10 GB for an 8.5 GB AEA).
set -euo pipefail
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
IPSW_BIN="${IPSW_BIN:-$HOME/.local/bin/ipsw-bin}"
command -v 7z >/dev/null || { echo "need 7z"; exit 2; }
[ -x "$IPSW_BIN" ] || { echo "need $IPSW_BIN (blacktop ipsw)"; exit 2; }

if [ "${1:-}" = "--diff" ]; then
    old="$2"; new="$3"; out="${4:-$(dirname "$new")/extract_27.3/kernel-diff}"
    TMPDIR="${TMPDIR:-$(dirname "$new")/ipsw_tmp}" \
    IPSW_APFS_FUSE_PATH="${IPSW_APFS_FUSE_PATH:-$HOME/.local/bin/apfs-fuse}" \
    "$IPSW_BIN" diff "$old" "$new" --allow-list __TEXT.__text --markdown --output "$out"
    echo "diff report: $out"; exit 0
fi

IPSW="$(readlink -f "$1")"
OUT="${2:-$(dirname "$IPSW")/extract_27.3/$(basename "$IPSW" .ipsw)}"
BUILD="$(basename "$IPSW" .ipsw)"   # e.g. iPhone14,7_27.3_24C69_Restore
DEV="${BUILD%%_*}"
DEVDIR="$OUT/$DEV"; mkdir -p "$DEVDIR/ramdisk" "$DEVDIR/dyld"
T="${TMPDIR:-$OUT/ipsw_tmp}"; mkdir -p "$T"
LOG="$OUT/EXTRACT-LOG.md"; touch "$LOG"
log() { echo "[$(date +%T)] $*" | tee -a "$LOG"; }

log "== 1/6 build-manifest + firmware components ($BUILD)"
"$IPSW_BIN" extract --kernel --sep --dtree --iboot -o "$DEVDIR" "$IPSW" 2>&1 | tail -1 || true
"$IPSW_BIN" info "$IPSW" > "$OUT/info-$DEV.txt" 2>&1 || true
unzip -j -p "$IPSW" BuildManifest.plist > "$DEVDIR/BuildManifest.plist" 2>/dev/null || \
  unzip -l "$IPSW" | grep -oE '[^ ]+BuildManifest\.plist' | head -1 | xargs -I{} unzip -j -p "$IPSW" {} > "$DEVDIR/BuildManifest.plist"

log "== 2/6 restore ramdisks (IM4P rdsk -> raw APFS)"
for m in $(unzip -l "$IPSW" | awk 'NF==4 && $4 ~ /^[0-9]+-[0-9]+-[0-9]+\.dmg$/ {print $4}' | sort -u); do
    unzip -j -p "$IPSW" "$m" > "$DEVDIR/ramdisk/$m"
    if head -c32 "$DEVDIR/ramdisk/$m" | grep -q "IM4P"; then
        "$IPSW_BIN" img4 im4p extract -o "$DEVDIR/ramdisk/${m%.dmg}-raw.dmg" "$DEVDIR/ramdisk/$m" >/dev/null 2>&1 || true
    fi
done
ls -lh "$DEVDIR/ramdisk/" | tee -a "$LOG" || true

log "== 3/6 AEA cryptexes: stage + key + decrypt"
AEA_LIST=$(unzip -l "$IPSW" | grep -oE '[^ ]+\.dmg\.aea' | tr -d '\r' | sort -u || true)
for m in $AEA_LIST; do
    name=$(basename "$m")
    [ -f "$T/$name" ] || unzip -j -p "$IPSW" "$m" > "$T/$name"
    if [ -f "$T/${name%.aea}.dmg" ]; then log "  $name already decrypted"; continue; fi
    KEY=$("$IPSW_BIN" fw aea -k "$T/$name")
    log "  $name key=$KEY"
    "$IPSW_BIN" fw aea -b "$KEY" -o "$T/" "$T/$name"
done

log "== 4/6 dyld_shared_cache sets"
i=0
for dmg in "$T"/*.dmg; do
    i=$((i+1)); sub="dyld$i"
    7z x -y -o"$DEVDIR/dyld/$sub" "$dmg" 'System/Library/Caches/com.apple.dyld/*' >/dev/null 2>&1 || true
done
DD=$(find "$DEVDIR/dyld" -type d -name com.apple.dyld | head -1)

log "== 5/6 LZBITMAP-compressed DSC members (decmpfs type 14)"
LZB="$DEVDIR/lzbdec2"
[ -x "$LZB" ] || { g++ -O2 -o "$LZB" "$HERE/lzbdec2.cpp"; }
for pair in $(cd "$DD" 2>/dev/null && ls | grep 'decmpfs' | sed 's/:com.apple.decmpfs//' | sort -u || true); do
    attr="$DD/$pair:com.apple.decmpfs"; rf="$DD/$pair:com.apple.ResourceFork"
    [ -f "$attr" ] && [ -f "$rf" ] || continue
    "$LZB" "$attr" "$rf" "$DD/$pair" 2>&1 | tail -1
done

log "== 6/6 cleanup + summary"
find "$DEVDIR" -name "*:com.apple.*" -delete 2>/dev/null || true
echo "--- summary" | tee -a "$LOG"
du -sh "$DEVDIR" | tee -a "$LOG"
find "$DEVDIR" -type f | wc -l | tee -a "$LOG"
log "DONE: extraction tree at $DEVDIR"
