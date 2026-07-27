#!/usr/bin/env python3
"""Fail closed outside the dedicated Linux/Mininet reference environment."""

from __future__ import annotations

import platform
import sys


def main() -> int:
    if platform.system() != "Linux":
        print("T-P0-002: NOT READY — direct OVS control is permitted only in the dedicated Linux Mininet VM.")
        return 2
    print("T-P0-002: NOT IMPLEMENTED — P0-W09 must add its scoped OVS smoke procedure and fixtures.")
    print("No OVS, Mininet, sudo, or network command was executed by this bootstrap target.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
