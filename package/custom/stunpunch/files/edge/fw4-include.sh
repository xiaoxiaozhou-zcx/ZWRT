#!/bin/sh
# SPDX-License-Identifier: MIT
# FW4 reload/restart hook for the integrated STUN Punch edge gateway.

/usr/libexec/stunpunch/edge-ctl fw-heal >/dev/null 2>&1 &
exit 0
