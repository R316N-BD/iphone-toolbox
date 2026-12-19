#!/usr/bin/env python3
"""backup_extract.py — browse and extract app data from an iTunes-style iOS backup.

Works against the standard backup format produced by `idevicebackup2` or
`pymobiledevice3 backup2` (Manifest.db + 256 hex buckets). No jailbreak,
no house_arrest, no paid profile needed: the backup daemon reads every
app's container with system privileges, including apps that reject
house_arrest on iOS 27 (see docs/HOUSE-ARREST-27.3.md).

CLI:
  backup_extract.py <backup_dir> list-apps
  backup_extract.py <backup_dir> list    <bundle-id-or-domain> [path-prefix]
  backup_extract.py <backup_dir> extract <bundle-id-or-domain> <relative-path> [more paths...]
  backup_extract.py <backup_dir> extract-app <bundle-id> [outdir]

`extract` writes into ./backup-extract/ by default (override with --out).
"""
from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import sys
from typing import Dict, Iterable, List, Optional, Tuple

APP_PREFIX = "AppDomain-"
GROUP_PREFIX = "AppDomainGroup-"


def find_manifest(backup_dir: str) -> Tuple[str, str]:
    """Return (manifest_db_path, udid). Accepts either the parent dir or the UDID dir."""
    cand = os.path.join(backup_dir, "Manifest.db")
    if os.path.isfile(cand):
        return cand, os.path.basename(os.path.abspath(backup_dir))
    for name in sorted(os.listdir(backup_dir)):
        cand = os.path.join(backup_dir, name, "Manifest.db")
        if os.path.isfile(cand):
            return cand, name
    raise FileNotFoundError(
        f"No Manifest.db under {backup_dir} — is this a completed backup directory?"
    )


class Backup:
    def __init__(self, backup_dir: str):
        self.manifest_path, self.udid = find_manifest(backup_dir)
        self.root = os.path.dirname(self.manifest_path)
        self.db = sqlite3.connect(f"file:{self.manifest_path}?mode=ro", uri=True)
        self.db.row_factory = sqlite3.Row

    # ---------- queries ----------

    def domains(self) -> List[Dict]:
        out = []
        for row in self.db.execute(
            "SELECT domain, COUNT(*) AS n FROM files WHERE domain IS NOT NULL GROUP BY domain ORDER BY n DESC"
        ):
            dom = row["domain"]
            kind = "group" if dom.startswith(GROUP_PREFIX) else ("app" if dom.startswith(APP_PREFIX) else "system")
            name = (
                dom[len(APP_PREFIX):] if kind == "app"
                else dom[len(GROUP_PREFIX):] if kind == "group"
                else dom
            )
            out.append({"domain": dom, "kind": kind, "name": name, "files": row["n"]})
        return out

    def apps(self) -> List[Dict]:
        return [d for d in self.domains() if d["kind"] == "app"]

    def groups(self) -> List[Dict]:
        return [d for d in self.domains() if d["kind"] == "group"]

    def resolve_domain(self, key: str) -> str:
        """Accept 'com.foo.Bar', 'AppDomain-com.foo.Bar' or 'AppDomainGroup-...'."""
        if key.startswith(APP_PREFIX) or key.startswith(GROUP_PREFIX):
            return key
        cand = APP_PREFIX + key
        if self._exists_domain(cand):
            return cand
        cand = GROUP_PREFIX + key
        if self._exists_domain(cand):
            return cand
        raise KeyError(f"No backup domain for {key!r} (neither AppDomain- nor AppDomainGroup- prefix)")

    def _exists_domain(self, domain: str) -> bool:
        row = self.db.execute("SELECT 1 FROM files WHERE domain=? LIMIT 1", (domain,)).fetchone()
        return row is not None

    def list_files(self, domain: str, prefix: str = "") -> List[Tuple[str, int]]:
        """Return [(relativePath, size)] under prefix. Sizes come from the embedded
        file-record plist when present ($Length$ inside the blob)."""
        dom = self.resolve_domain(domain)
        q = "SELECT fileID, relativePath, file FROM files WHERE domain=? AND relativePath LIKE ?"
        like = prefix + "%" if prefix else "%"
        rows = self.db.execute(q, (dom, like)).fetchall()
        out: List[Tuple[str, int]] = []
        for r in rows:
            size = 0
            blob = r["file"]
            if blob:
                size = _plist_length(blob)
            out.append((r["relativePath"], size))
        out.sort(key=lambda t: t[0])
        return out

    def _file_id(self, domain: str, relative_path: str) -> Optional[str]:
        row = self.db.execute(
            "SELECT fileID FROM files WHERE domain=? AND relativePath=?", (domain, relative_path)
        ).fetchone()
        return row["fileID"] if row else None

    def bucket_path(self, file_id: str) -> str:
        return os.path.join(self.root, file_id[:2], file_id)

    # ---------- extraction ----------

    def extract_files(self, domain_key: str, paths: Iterable[str], outdir: str) -> List[str]:
        dom = self.resolve_domain(domain_key)
        written = []
        for rel in paths:
            fid = self._file_id(dom, rel)
            if not fid:
                print(f"skip (not in backup): {rel}", file=sys.stderr)
                continue
            src = self.bucket_path(fid)
            if not os.path.isfile(src):
                print(f"skip (no blob on disk): {rel}", file=sys.stderr)
                continue
            dst = os.path.join(outdir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            written.append(dst)
        return written

    def extract_app(self, domain_key: str, outdir: str, prefix: str = "") -> List[str]:
        dom = self.resolve_domain(domain_key)
        files = self.list_files(dom, prefix)
        out: List[str] = []
        for rel, _size in files:
            fid = self._file_id(dom, rel)
            if not fid:
                continue
            src = self.bucket_path(fid)
            if not os.path.isfile(src):
                continue
            dst = os.path.join(outdir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            out.append(dst)
        return out


def _plist_length(blob: bytes) -> int:
    """Cheap length read out of the embedded binary-plist file record.
    Falls back to 0 on anything unexpected — never fail a listing over metadata."""
    try:
        import plistlib
        rec = plistlib.loads(blob)
        v = rec.get("$Length$") or rec.get("Length")
        return int(v) if v is not None else 0
    except Exception:
        return 0


# ---------- CLI ----------

def _fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n/1024:.1f} {unit}"
        n /= 1024
    return f"{n} B"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("backup_dir")
    ap.add_argument("command", choices=["list-apps", "list", "extract", "extract-app"])
    ap.add_argument("target", nargs="?", help="bundle id / domain (list/extract/extract-app)")
    ap.add_argument("paths", nargs="*", help="relative paths (extract) or path prefix (list)")
    ap.add_argument("--out", default="backup-extract", help="output directory for extraction")
    args = ap.parse_args(argv)

    try:
        b = Backup(args.backup_dir)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if args.command == "list-apps":
        for d in b.apps():
            print(f"{d['files']:>7,}  {d['name']}")
        print(f"-- {len(b.apps())} app domains, {len(b.groups())} group domains "
              f"({b.udid}, {os.path.dirname(b.manifest_path)})")
        return 0

    if not args.target:
        print("error: this command needs a bundle id / domain", file=sys.stderr)
        return 2

    if args.command == "list":
        prefix = args.paths[0].rstrip("/") + "/" if args.paths else ""
        for rel, size in b.list_files(args.target, prefix):
            print(f"{_fmt_size(size):>10}  {rel}")
        return 0

    if args.command == "extract":
        if not args.paths:
            print("error: extract needs at least one relative path", file=sys.stderr)
            return 2
        out = os.path.join(args.out, b.udid)
        written = b.extract_files(args.target, args.paths, out)
        for w in written:
            print(f"extracted: {w}")
        return 0 if written else 1

    if args.command == "extract-app":
        out = os.path.join(args.out, b.udid, args.target)
        written = b.extract_app(args.target, out)
        print(f"extracted {len(written)} files -> {out}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
