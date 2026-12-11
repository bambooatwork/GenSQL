#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.enums import PRIORITY

__priority__ = PRIORITY.NORMAL

# Keywords split in half with an inline comment between the halves
KEYWORDS = (
    "SELECT", "UNION", "INSERT", "UPDATE", "DELETE", "FROM", "WHERE",
    "JOIN", "GROUP", "ORDER", "HAVING", "LIMIT", "TOP", "INTO", "VALUES",
    "SET", "TABLE", "DATABASE", "SCHEMA", "AND", "OR",
)

KEYWORD_RE = re.compile(r"\b(%s)\b" % "|".join(KEYWORDS), re.IGNORECASE)

def tamper(payload, **kwargs):
    """
    Splits every SQL keyword with an inline comment (SELECT -> SEL/**/ECT)

    Requirement:
        * Microsoft SQL Server

    Notes:
        * Useful to bypass web application firewalls that match keywords as
          whole words, or that strip a keyword only once in a single pass

    >>> tamper('1 UNION SELECT 1')
    '1 UN/**/ION SEL/**/ECT 1'
    """

    retVal = payload

    if payload:
        # Only outside quoted strings: splitting a keyword inside a string
        # literal changes the data, not the statement
        pieces = re.split(r"('[^']*'|\"[^\"]*\")", payload)
        retVal = ""
        for index, piece in enumerate(pieces):
            if index % 2 == 0:
                piece = KEYWORD_RE.sub(
                    lambda match: match.group(0)[:len(match.group(0)) // 2]
                    + "/**/"
                    + match.group(0)[len(match.group(0)) // 2:],
                    piece,
                )
            retVal += piece

    return retVal