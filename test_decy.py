import argparse, base64, hashlib

def rotr1(bs: bytes) -> bytes:
    return bytes(((b >> 1) | ((b & 1) << 7)) & 0xFF for b in bs)

def xor_repeat(data: bytes, key: bytes) -> bytes:
    k = len(key)
    return bytes(b ^ key[i % k] for i, b in enumerate(data))

def key_bytes(secret: str = None, ip: str = None) -> bytes:
    if secret is not None:
        return secret.encode()
    if ip is None:
        ip = "127.0.0.1"
    return hashlib.md5(ip.encode()).hexdigest().encode()  # md5_hex(ip) as bytes

def decrypt_flag(b64url: str, secret: str = None, ip: str = None) -> str:
    xored = rotr1(base64.urlsafe_b64decode(b64url + "=="))
    plain = xor_repeat(xored, key_bytes(secret, ip))
    try: return plain.decode()
    except UnicodeDecodeError: return plain.decode("latin-1")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="substring between FLAG=> and ;NAME=")
    ap.add_argument("--secret", help="the ?secret you used")
    ap.add_argument("--ip", help="client IP if no secret (uses md5(ip))")
    args = ap.parse_args()
    print(decrypt_flag(args.data, secret=args.secret, ip=args.ip))
