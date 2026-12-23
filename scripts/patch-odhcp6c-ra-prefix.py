#!/usr/bin/env python3
"""Inject SG350H WAN RA /64 prefix into odhcp6c's dhcpv6.script.

The injected block exposes the upstream RA /64 as a delegated prefix with
class=CU so network.CU (lan3.444, 192.168.8.1) can receive IPv6 via RA.
Idempotent: running it on an already-patched file verifies the marker and exits 0.
"""
import pathlib
import sys

MARK = "# CU RA-PREFIX INJECT:"
ANCHOR = "\tfor prefix in $USERPREFIX; do"


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <path/to/dhcpv6.script>")
    target = pathlib.Path(sys.argv[1])
    block_path = pathlib.Path(__file__).with_name("odhcp6c-ra-prefix-block.txt")
    text = target.read_text(encoding="utf-8")

    if MARK in text:
        if "class=CU" not in text:
            raise SystemExit(f"ERROR: marker exists but class=CU missing in {target}")
        print(f"RA prefix injection already present: {target}")
        return 0

    block = block_path.read_text(encoding="utf-8").rstrip("\n")
    count = text.count(ANCHOR)
    if count != 1:
        raise SystemExit(f"ERROR: expected exactly one anchor {ANCHOR!r}, found {count} in {target}")

    patched = text.replace(ANCHOR, block + "\n" + ANCHOR, 1)
    target.write_text(patched, encoding="utf-8")
    if MARK not in patched or "class=CU" not in patched:
        raise SystemExit(f"ERROR: injection verification failed for {target}")
    print(f"RA prefix injection applied: {target} ({len(text)} -> {len(patched)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())