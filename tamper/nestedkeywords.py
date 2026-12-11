#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.enums import PRIORITY

__priority__ = PRIORITY.NORMAL

KEYWORDS = (
    "SELECT", "UNION", "FROM", "WHERE", "AND", "OR", "ORDER", "BY",
    "INSERT", "UPDATE", "DELETE", "HAVING", "LIMIT", "NULL",
)

KEYWORD_RE = re.compile(r"\b(%s)\b" % "|".join(KEYWORDS), re.IGNORECASE)

def dependencies():
    pass

def _nest(match):
    word = match.group(0)
    middle = len(word) // 2
    return word[:middle] + word + word[middle:]

def tamper(payload, **kwargs):
    """
    Doubles each SQL keyword inside itself (e.g. SELECT -> SELSELECTECT)

    Useful against filters that strip a keyword in a single pass: removing the
    inner copy leaves the original keyword behind, which the engine then runs.

    Notes:
        * Keyword case is kept: select -> selselectect
        * Only whole words from KEYWORDS are changed, so identifiers such as
          "selected" or "orderly" are left alone

    >>> tamper('1 UNION SELECT 1')
    '1 UNUNIONION SELSELECTECT 1'
    >>> tamper('1 AND 2>1')
    '1 AANDND 2>1'
    >>> tamper('selected')
    'selected'
    """

    retVal = payload

    if payload:
        retVal = KEYWORD_RE.sub(_nest, payload)

    return retVal
