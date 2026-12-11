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
    Converts every single-quoted string literal to a hex literal ('admin' -> 0x61646d696e)

    Requirement:
        * MySQL

    Notes:
        * Useful to bypass filters that block quote characters and string
          contents but let hex literals through unchanged

    >>> tamper("SELECT * FROM t WHERE name='admin'")
    'SELECT * FROM t WHERE name=0x61646d696e'
    """

    retVal = payload

    if payload:
        retVal = re.sub(
            r"'([^'\\]*)'",
            lambda match: "0x" + match.group(1).encode("utf-8").hex(),
            payload,
        )

    return retVal