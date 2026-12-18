"""Passive USB snapshot and event interpretation for the ios CLI."""

import json
import re
import subprocess
import sys
from pathlib import Path

MODES = {
    '12a0': 'Normal iOS (iPhone 4S)',
    '1227': 'DFU',
    **{pid: 'Recovery' for pid in ('1280', '1281', '1282', '1283')},
}
SNAPSHOT = re.compile(r'^Bus \d+ Device \d+: ID 05ac:([\da-f]{4})\b', re.I)
UEVENT = re.compile(r'^(?:KERNEL|UDEV)\[\s*([\d.]+)\]\s+(add|remove)\s+(\S+)\s+\(usb\)')
PRODUCT = re.compile(r'^PRODUCT=0*5ac/([\da-f]{1,4})/', re.I)
JOURNAL = re.compile(r'\bkernel: usb ([\w.:-]+): .*?idVendor=05ac, idProduct=([\da-f]{4})\b', re.I)
DISCONNECT = re.compile(r'\bkernel: usb ([\w.:-]+): USB disconnect\b', re.I)
GUIDE = '''iPhone 4S USB mode reference
  05ac:12a0  Normal iOS. No information about lockout, unlock, or Trust.
  05ac:1281  Recovery. Cable/iTunes graphic on the phone.
  05ac:1227  DFU. Black screen; the USB ID confirms the mode.

A USB remove event is the old connection ending, not a button press or a
prediction. The next recognized add event tells you the new mode. A single
snapshot does not reveal earlier modes. No Apple device on USB does not
prove the phone is off; it may have power but no USB data connection.

On a 4S, for Recovery hold Home + top Power past the Apple logo to the
cable/iTunes graphic; to reboot, release at the Apple logo instead. For stock
DFU, hold both buttons about 8 seconds, release Power only, and continue
holding Home until the PC detects DFU. Timing is approximate, not evidence.
To exit stock DFU, force-restart with Home + top Power.

“iPhone/iPod is disabled” text means a passcode lockout, not Recovery or DFU.
Exiting those modes does not clear it. A forgotten-passcode Restore erases
local data; check for backups before restoring.

Capture USB events on Linux (Ctrl+C to stop):
  udevadm monitor --kernel --property --subsystem-match=usb/usb_device > usb.log
Then read them with: ios dev usb --from-log usb.log
'''


def parse(text):
    records = []
    pending = None

    def record(event, pid=None, port=None, timestamp=None):
        mode = None
        if event != 'remove' and pid:
            if pid not in MODES and not pid.startswith('12'):
                return  # Apple peripheral (keyboard, BT, SD reader) — not an iDevice
            mode = MODES.get(pid) or 'iPhone/iPad (normal mode)'
        records.append({
            'event': event, 'usb_id': f'05ac:{pid}' if pid else None,
            'mode': mode,
            'port': port, 'timestamp': timestamp,
        })

    def flush():
        nonlocal pending
        if pending and (pending[0] == 'remove' or pending[1] in MODES):
            record(*pending)
        pending = None

    for line in text.splitlines():
        if m := UEVENT.match(line):
            flush()
            pending = [m[2], None, m[3].rsplit('/', 1)[-1], m[1]]
        elif pending and (m := PRODUCT.match(line)):
            pid = m[1].lower().zfill(4)
            pending[1] = pid
        elif m := SNAPSHOT.match(line):
            flush()
            record('snapshot', m[1].lower())
        elif m := JOURNAL.search(line):
            flush()
            record('add', m[2].lower(), m[1], line.split()[0])
        elif m := DISCONNECT.search(line):
            flush()
            record('remove', port=m[1], timestamp=line.split()[0])
        elif not line.strip():
            flush()
    flush()
    return records


def cli(args):
    if args.guide:
        print(GUIDE, end='')
        return 0
    if args.from_log == '-':
        text = sys.stdin.read()
    elif args.from_log is not None:
        text = Path(args.from_log).read_text(encoding='utf-8', errors='replace')
    else:
        result = subprocess.run(['lsusb'], capture_output=True, text=True, check=True, timeout=10)
        text = result.stdout
    records = parse(text)
    if args.json:
        print(json.dumps(records, indent=2))
    elif not records:
        print('No recognized iPhone USB mode or USB removal in this capture.' if args.from_log is not None
              else 'No recognized iPhone USB device detected in the current snapshot.')
    else:
        for row in records:
            prefix = ' '.join(filter(None, (row['timestamp'], row['port'])))
            if row['event'] == 'remove':
                result = f"USB remove ({row['usb_id'] or 'device not identified'}): next mode unknown"
            else:
                result = f"{row['event']}: {row['usb_id']} — {row['mode']}"
            print(f'{prefix}  {result}' if prefix else result)
    return 0


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(prog='usbmodes', description='Read-only iPhone USB mode snapshot/log reader')
    src = ap.add_mutually_exclusive_group()
    src.add_argument('--from-log', metavar='FILE', help='read a USB log; use - for stdin')
    src.add_argument('--guide', action='store_true', help='show mode and lockout reference')
    ap.add_argument('--json', action='store_true', help='print structured observations')
    _args, _ = ap.parse_known_args()
    if _args.guide and _args.json:
        ap.error('--guide cannot be combined with --json')
    sys.exit(cli(_args))
