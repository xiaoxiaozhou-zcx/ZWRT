#!/usr/bin/env python3
import re
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    text = f.read()

# The SmartDNS feed normally downloads/builds the WebUI from source.
# This build uses the matching prebuilt 48.4-r1 UI package instead.
text = re.sub(
    r"\ndefine Download/smartdns-webui\n.*?\nendef\n",
    "\n",
    text,
    flags=re.S,
)
text = re.sub(
    r"ifneq \(\$\(CONFIG_PACKAGE_smartdns-ui\),\)\n.*?\nendif\n",
    "",
    text,
    flags=re.S,
)

with open(path, "w", encoding="utf-8") as f:
    f.write(text)

if "Download/smartdns-webui" in text:
    raise SystemExit("smartdns-webui download block still present")
