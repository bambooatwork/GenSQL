#!/usr/bin/env python
# JeevSQL Tamper: casefuzz - by Jeevraj
# Advanced case fuzzing with Unicode look-alike characters.
from lib.core.enums import PRIORITY
import random, re

__priority__ = PRIORITY.NORMAL

LOOKALIKES = {
    # Vowels and common SQL chars — Cyrillic + Greek + fullwidth
    'a': [u'\u0430', u'\u0251', u'\u03b1', u'\uff41', 'a', 'A'],
    'e': [u'\u0435', u'\u03b5', u'\u0454', u'\uff45', 'e', 'E'],
    'o': [u'\u043e', u'\u03bf', u'\u03c3', u'\uff4f', 'o', 'O'],
    'c': [u'\u0441', u'\u03c2', u'\u00e7', u'\uff43', 'c', 'C'],
    'p': [u'\u0440', u'\u03c1', u'\uff50', 'p', 'P'],
    'x': [u'\u0445', u'\u03c7', u'\uff58', 'x', 'X'],
    # SQL keyword characters
    's': [u'\u0455', u'\u0161', u'\uff53', 's', 'S'],
    'l': [u'\u04c0', u'\u217c', u'\uff4c', 'l', 'L'],
    't': [u'\u0442', u'\u03c4', u'\uff54', 't', 'T'],
    'u': [u'\u0446', u'\u03c5', u'\uff55', 'u', 'U'],
    'n': [u'\u0578', u'\u03b7', u'\uff4e', 'n', 'N'],
    'i': [u'\u0456', u'\u03b9', u'\u1ec9', u'\uff49', 'i', 'I'],
    'r': [u'\u0433', u'\u03c1', u'\uff52', 'r', 'R'],
    'd': [u'\u0501', u'\u03b4', u'\uff44', 'd', 'D'],
    'w': [u'\u0428', u'\u03c9', u'\uff57', 'w', 'W'],
    'h': [u'\u04bb', u'\u03b7', u'\uff48', 'h', 'H'],
    'f': [u'\u0192', u'\uff46', 'f', 'F'],
    'b': [u'\u0432', u'\u03b2', u'\uff42', 'b', 'B'],
    'k': [u'\u043a', u'\u03ba', u'\uff4b', 'k', 'K'],
    'g': [u'\u0261', u'\u03b3', u'\uff47', 'g', 'G'],
    'm': [u'\u043c', u'\u03bc', u'\uff4d', 'm', 'M'],
    'v': [u'\u0432', u'\u03bd', u'\uff56', 'v', 'V'],
    'y': [u'\u0443', u'\u03b3', u'\uff59', 'y', 'Y'],
    'z': [u'\u0437', u'\u03b6', u'\uff5a', 'z', 'Z'],
}

def dependencies(): pass

def tamper(payload, **kwargs):
    if not payload:
        return payload
    result = []
    for ch in payload:
        low = ch.lower()
        if low in LOOKALIKES and random.random() < 0.25:
            result.append(random.choice(LOOKALIKES[low]))
        elif ch.isalpha() and random.random() < 0.4:
            result.append(ch.upper() if ch.islower() else ch.lower())
        else:
            result.append(ch)
    return ''.join(result)
