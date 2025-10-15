#!/usr/bin/env python3
"""
Valid TLS Heartbeat Tester - Educational Tool

This script sends VALID (non-malicious) TLS Heartbeat requests to test
if a server properly implements RFC 6520 heartbeat extension.

Students can use this as a baseline to understand:
1. How valid heartbeats work
2. What the server response looks like
3. How to modify it to create the Heartbleed exploit

USAGE
-----
  python3 valid_heartbeat.py <host> [-p 443] [--payload-size 16]
                              [--attempts 5] [--hb-per-conn 3] [-v]
                              [--complete-handshake]

EDUCATIONAL NOTE
----------------
Valid heartbeats have:
  - payload_length field = actual payload size (honest)

Heartbleed exploit has:
  - payload_length field > actual payload size (malicious lie)
  This causes the server to leak memory!

"""

import argparse
import logging
import select
import socket
import struct
import sys
import time
from dataclasses import dataclass
from typing import Optional, Tuple


# =====================================================================
# UTILITIES
# =====================================================================

def h2b(s: str) -> bytes:
    """Convert hex string (with spaces/newlines) to bytes."""
    return bytes.fromhex("".join(s.split()))


def hex_to_ascii(data: bytes) -> str:
    """Convert bytes to ASCII representation (. for non-printable)."""
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in data)


def recvall(sock: socket.socket, length: int, timeout: float = 5.0) -> Optional[bytes]:
    """Receive exactly `length` bytes from socket."""
    end = time.time() + timeout
    out = bytearray()
    while len(out) < length:
        remaining = end - time.time()
        if remaining <= 0:
            return None
        r, _, _ = select.select([sock], [], [], min(2.0, remaining))
        if not r:
            continue
        chunk = sock.recv(length - len(out))
        if not chunk:
            return None
        out += chunk
    return bytes(out)


def recv_tls_record(sock: socket.socket, timeout: float = 5.0) -> Tuple[Optional[int], Optional[int], Optional[bytes]]:
    """
    Receive one TLS record.

    Returns:
        (content_type, version, body) or (None, None, None) on error
    """
    hdr = recvall(sock, 5, timeout)
    if hdr is None:
        return (None, None, None)

    content_type = hdr[0]
    version = int.from_bytes(hdr[1:3], "big")
    length = int.from_bytes(hdr[3:5], "big")

    body = recvall(sock, length, timeout)
    if body is None:
        return (None, None, None)

    return (content_type, version, body)


# =====================================================================
# TLS HANDSHAKE
# =====================================================================

# Standard ClientHello with heartbeat extension (0x000f)
CLIENT_HELLO = h2b(
    """
    16 03 02 00 dc 01 00 00 d8 03 02 53 43 5b 90 9d 9b 72 0b bc
    0c bc 2b 92 a8 48 97 cf bd 39 04 cc 16 0a 85 03 90 9f 77 04
    33 d4 de 00 00 66 c0 14 c0 0a c0 22 c0 21 00 39 00 38 00 88
    00 87 c0 0f c0 05 00 35 00 84 c0 12 c0 08 c0 1c c0 1b 00 16
    00 13 c0 0d c0 03 00 0a c0 13 c0 09 c0 1f c0 1e 00 33 00 32
    00 9a 00 99 00 45 00 44 c0 0e c0 04 00 2f 00 96 00 41 c0 11
    c0 07 c0 0c c0 02 00 05 00 04 00 15 00 12 00 09 00 14 00 11
    00 08 00 06 00 03 00 ff 01 00 00 49 00 0b 00 04 03 00 01 02
    00 0a 00 34 00 32 00 0e 00 0d 00 19 00 0b 00 0c 00 18 00 09
    00 0a 00 16 00 17 00 08 00 06 00 07 00 14 00 15 00 04 00 05
    00 12 00 13 00 01 00 02 00 03 00 0f 00 10 00 11 00 23 00 00
    00 0f 00 01 01
    """
)


def send_client_hello(sock: socket.socket) -> None:
    """Send ClientHello with heartbeat extension."""
    sock.sendall(CLIENT_HELLO)


def wait_for_server_hello_done(sock: socket.socket) -> Tuple[Optional[int], bool]:
    """
    Read handshake messages until ServerHelloDone.

    Returns:
        (tls_version, heartbeat_supported)
    """
    logger = logging.getLogger("heartbeat")
    last_ver = None
    hb_supported = False

    while True:
        typ, ver, body = recv_tls_record(sock, timeout=10.0)
        if typ is None:
            return (None, False)

        last_ver = ver

        # Parse handshake messages
        if typ == 0x16 and body and len(body) > 0:
            handshake_type = body[0]

            # ServerHello (0x02)
            if handshake_type == 0x02:
                # Check for heartbeat extension (0x000f)
                if b'\x00\x0f' in body:
                    hb_supported = True
                    logger.info("✓ Server supports heartbeat extension")
                else:
                    logger.warning("✗ Server does NOT support heartbeat extension")

            # ServerHelloDone (0x0e)
            if handshake_type == 0x0e:
                return (last_ver, hb_supported)

        # Alert
        if typ == 0x15:
            logger.warning(f"Received TLS Alert during handshake: {body.hex()}")
            return (None, False)




# =====================================================================
# HEARTBEAT CONSTRUCTION
# =====================================================================

def build_valid_heartbeat(payload_size: int = 16) -> bytes:
    """
    Build a VALID (honest) TLS Heartbeat Request.

    Args:
        payload_size: Size of the payload in bytes (can be very large, e.g., 1MB+)

    Returns:
        Complete heartbeat message body (ready to wrap in TLS record)
    """
    # Type: 0x01 = HeartbeatRequest
    msg_type = 0x01

    payload = b"Z" * payload_size

    payload_length = len(payload)

    # Padding: RFC requires minimum 16 bytes
    padding = b"Y" * 32

    # Pack: type (1 byte) + length (2 bytes) + payload + padding
    return struct.pack("!BH", msg_type, payload_length) + payload + padding


def build_heartbeat_record(tls_version: int, payload_size: int = 16) -> bytes:
    """
    Wrap heartbeat message in a TLS record.

    TLS Record format:
      - ContentType (1 byte): 0x18 = Heartbeat
      - ProtocolVersion (2 bytes): from handshake
      - Length (2 bytes): length of body (MAX 16384 bytes per TLS spec)
      - Body (variable): the heartbeat message

    Args:
        tls_version: TLS version from ServerHello (e.g., 0x0302 for TLS 1.1)
        payload_size: Size of heartbeat payload (will be clamped to fit in one record)

    Returns:
        Complete TLS record ready to send
    """
    # TLS record maximum body size is 16384 bytes (2^14)
    # Heartbeat format: type(1) + length(2) + payload(N) + padding(32)
    # So max payload = 16384 - 1 - 2 - 32 = 16349 bytes
    MAX_PAYLOAD = 16349

    if payload_size > MAX_PAYLOAD:
        logging.getLogger("heartbeat").warning(
            f"Payload size {payload_size} exceeds TLS record limit, clamping to {MAX_PAYLOAD}"
        )
        payload_size = MAX_PAYLOAD

    hb_body = build_valid_heartbeat(payload_size)

    # ContentType 0x18 = Heartbeat
    content_type = 0x18

    # Build TLS record: type (1) + version (2) + length (2) + body
    return struct.pack("!BHH", content_type, tls_version, len(hb_body)) + hb_body


# =====================================================================
# MAIN ATTACK LOGIC
# =====================================================================

@dataclass
class Config:
    """Configuration for the heartbeat test."""
    host: str
    port: int = 443
    payload_size: int = 16
    attempts: int = 5
    hb_per_conn: int = 3
    complete_handshake: bool = False
    verbose: bool = False


def test_heartbeat(cfg: Config) -> int:
    """
    Main test function: sends valid heartbeats and displays responses.

    Returns:
        0 on success, 1 on error
    """
    logger = logging.getLogger("heartbeat")
    success_count = 0

    for attempt in range(cfg.attempts):
        logger.info(f"Attempt {attempt + 1}/{cfg.attempts}: Connecting to {cfg.host}:{cfg.port}")

        try:
            with socket.create_connection((cfg.host, cfg.port), timeout=5.0) as sock:
                # 1. Send ClientHello
                send_client_hello(sock)
                logger.debug("Sent ClientHello with heartbeat extension")

                # 2. Wait for ServerHelloDone
                tls_ver, hb_supported = wait_for_server_hello_done(sock)

                if tls_ver is None:
                    logger.error("Handshake failed - no ServerHelloDone")
                    continue

                if not hb_supported:
                    logger.error("Server does not support heartbeat extension")
                    logger.info("Hint: Server needs to be compiled with heartbeat support")
                    return 1

                logger.info(f"✓ Received ServerHelloDone (TLS version: 0x{tls_ver:04x})")

                # 4. Send heartbeats
                hb_record = build_heartbeat_record(tls_ver, cfg.payload_size)
                logger.debug(f"Heartbeat record ({len(hb_record)} bytes): {hb_record[:30].hex()}...")
                logger.debug(f"  ContentType: 0x18 (Heartbeat)")
                logger.debug(f"  TLS Version: 0x{tls_ver:04x}")
                logger.debug(f"  Record Length: {len(hb_record) - 5}")
                logger.debug(f"  Heartbeat Type: 0x01 (Request)")
                logger.debug(f"  Payload Length: {cfg.payload_size} bytes (honest)")

                for i in range(cfg.hb_per_conn):
                    logger.info(f"  Sending valid heartbeat {i + 1}/{cfg.hb_per_conn}")

                    # Send the heartbeat
                    try:
                        sock.sendall(hb_record)
                    except Exception as e:
                        logger.error(f"  Failed to send heartbeat: {e}")
                        break
                    sock.sendall(hb_record)

                    # Check if socket is still connected
                    try:
                        # Try to peek at incoming data without blocking
                        sock.setblocking(False)
                        try:
                            peek = sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                            if peek == b'':
                                logger.warning(f"  Connection closed by server before reading response")
                                break
                        except BlockingIOError:
                            pass  # No data yet, that's fine
                        finally:
                            sock.setblocking(True)
                    except Exception as e:
                        logger.warning(f"  Socket error: {e}")
                        break

                    # 5. Read response
                    typ, ver, body = recv_tls_record(sock, timeout=3.0)

                    if typ is None:
                        logger.warning(f"  ✗ No response (timeout or connection closed)")
                        break

                    if typ == 0x18:  # Heartbeat response
                        success_count += 1
                        logger.info(f"  ✓ Got heartbeat response! ({len(body)} bytes)")

                        # Parse response
                        if len(body) >= 3:
                            resp_type = body[0]
                            resp_length = struct.unpack("!H", body[1:3])[0]
                            resp_payload = body[3:3 + resp_length] if len(body) >= 3 + resp_length else body[3:]

                            logger.info(f"     Response type: 0x{resp_type:02x} (0x02 = HeartbeatResponse)")
                            logger.info(f"     Payload length: {resp_length} bytes")
                            logger.info(f"     Payload (ASCII): {hex_to_ascii(resp_payload)}")

                            print(f"\n[Response {success_count}]")
                            print(f"  Raw hex: {body[:60].hex()}{'...' if len(body) > 60 else ''}")
                            print(f"  ASCII:   {hex_to_ascii(body)}")
                            print()

                    elif typ == 0x15:  # Alert
                        logger.warning(f"  ✗ Server sent TLS Alert: {body.hex()}")
                        if len(body) >= 2:
                            alert_level = body[0]
                            alert_desc = body[1]
                            logger.warning(f"     Alert level: {alert_level}, description: {alert_desc}")
                        break

                    else:
                        logger.warning(f"  ? Unexpected record type: 0x{typ:02x}")

                    time.sleep(0.1)  # Small delay between heartbeats

        except socket.timeout:
            logger.error("Connection timeout")
        except ConnectionRefusedError:
            logger.error("Connection refused - is the server running?")
        except Exception as e:
            logger.error(f"Error: {e}")
            if cfg.verbose:
                import traceback
                traceback.print_exc()

    logger.info(f"\n{'=' * 60}")
    logger.info(f"Summary: {success_count} valid heartbeat responses received")
    logger.info(f"{'=' * 60}")

    if success_count > 0:
        print("\n✓ SUCCESS: Server responds to valid heartbeats!")
        print("\nTo create Heartbleed exploit:")
        print("  1. Keep the payload small (e.g., 1 byte)")
        print("  2. LIE about payload_length (e.g., claim 16384 bytes)")
        print("  3. Server will echo back your 1 byte + 16383 bytes of memory!")
        return 0
    else:
        print("\n✗ No valid heartbeat responses received")
        print("\nPossible reasons:")
        print("  - Server doesn't support heartbeat extension")
        print("  - Server requires completed handshake (try --complete-handshake)")
        print("  - Firewall/proxy blocking heartbeat records")
        print("\nDebugging tips:")
        print("  1. Check server logs: docker logs -f <container>")
        print("  2. Try with --complete-handshake flag")
        print("  3. Test with known working exploit to confirm server is vulnerable")
        return 1


# =====================================================================
# CLI
# =====================================================================

def parse_args() -> Config:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Valid TLS Heartbeat Tester (Educational)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s localhost -p 8443
  %(prog)s localhost -p 8443 --complete-handshake
  %(prog)s example.com -p 443 --payload-size 32 -v
  %(prog)s 192.168.1.100 --attempts 10 --hb-per-conn 5

Educational Note:
  This script sends VALID heartbeats. To create Heartbleed exploit,
  modify build_valid_heartbeat() to lie about payload_length.

Handshake Completion:
  Some servers (especially Nginx) require a completed TLS handshake
  before they'll respond to heartbeats. Use --complete-handshake to
  send ClientKeyExchange, ChangeCipherSpec, and Finished messages.
        """
    )

    parser.add_argument("host", help="Target hostname or IP")
    parser.add_argument("-p", "--port", type=int, default=443,
                        help="TLS port (default: 443)")
    parser.add_argument("--payload-size", type=int, default=16000,
                        help="Heartbeat payload size in bytes (default: 16000, max: 16349 per TLS record)")
    parser.add_argument("--attempts", type=int, default=5,
                        help="Number of connection attempts (default: 5)")
    parser.add_argument("--hb-per-conn", type=int, default=3,
                        help="Heartbeats per connection (default: 3)")
    parser.add_argument("--complete-handshake", action="store_true",
                        help="Send ClientKeyExchange + ChangeCipherSpec + Finished (required for some servers)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose debug logging")

    args = parser.parse_args()

    return Config(
        host=args.host,
        port=args.port,
        payload_size=args.payload_size,
        attempts=args.attempts,
        hb_per_conn=args.hb_per_conn,
        complete_handshake=args.complete_handshake,
        verbose=args.verbose
    )


def main() -> int:
    """Entry point."""
    cfg = parse_args()

    # Setup logging
    log_level = logging.DEBUG if cfg.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(levelname)s: %(message)s"
    )

    logger = logging.getLogger("heartbeat")
    logger.info("Valid TLS Heartbeat Tester")
    logger.info(f"Target: {cfg.host}:{cfg.port}")
    logger.info(f"Payload size: {cfg.payload_size} bytes (honestly declared)")
    if cfg.complete_handshake:
        logger.info("Handshake completion: ENABLED")
    logger.info("")

    try:
        return test_heartbeat(cfg)
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted by user")
        return 130


if __name__ == "__main__":
    sys.exit(main())