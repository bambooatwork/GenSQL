"""GenSQL Defense - checks that help you secure your own code and website.

Three parts, all read-only towards other people's systems:

* :mod:`defense.scanner`   static audit of source files for SQL built by string
  interpolation or concatenation;
* :mod:`defense.webcheck`  passive review of a live site's headers, cookies and
  error output (no injection payloads are sent);
* :mod:`defense.hardening` a review checklist plus ready-to-adapt server, WAF
  and database-privilege rules.

Run it with ``python -m defense`` or through the menu in ``menu.py``.
"""

__version__ = "1.0.0"

__all__ = ["cli", "hardening", "models", "report", "scanner", "webcheck"]
