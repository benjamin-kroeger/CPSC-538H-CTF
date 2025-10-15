#!/usr/bin/env python3
import argparse, re, sys, pathlib, binascii

PATTERN = re.compile(r'FLAG\{[^}\r\n]{0,500}\}')

def as_ascii(data: bytes) -> str:
    # Keep printable ASCII; replace others with dots
    return ''.join(chr(b) if 32 <= b <= 126 else '.' for b in data)

def maybe_decode(s: bytes) -> bytes:
    # Try to interpret hex-dumps or raw; fall back to raw
    txt = s.decode('utf-8', errors='ignore').strip()
    # Try to peel common hexdump formats
    hexish = ''.join(c for c in txt if c in '0123456789abcdefABCDEF')
    if len(hexish) >= 4 and len(hexish) % 2 == 0:
        try:
            return binascii.unhexlify(hexish)
        except binascii.Error:
            pass
    return s  # raw

def scan_file(p: pathlib.Path) -> int:
    data = p.read_bytes()
    raw = maybe_decode(data)
    hay = as_ascii(raw)
    hits = 0
    for m in PATTERN.finditer(hay):
        print(f"{p}: {m.group(0)}")
        hits += 1
    return hits

def main():
    ap = argparse.ArgumentParser(description="Scan dumps for FLAG{...}")
    ap.add_argument("paths", nargs="+", help="files or directories")
    args = ap.parse_args()

    total = 0
    for path in args.paths:
        p = pathlib.Path(path)
        if p.is_dir():
            for f in p.rglob('*'):
                if f.is_file():
                    total += scan_file(f)
        elif p.is_file():
            total += scan_file(p)
        else:
            print(f"[!] Skipped non-existent: {p}", file=sys.stderr)

    if total == 0:
        print("No FLAG{...} markers found.", file=sys.stderr)

if __name__ == "__main__":
    main()
