"""GenSQL Defense - checks that help you secure your own code and website.

Parts, all read-only towards other people's systems:

* :mod:`defense.scanner`   static audit of source files for SQL built by string
  interpolation or concatenation;
* :mod:`defense.rules`     the wider catalogue: injection, secrets, crypto,
  configuration, authentication, exposure - each with a plain explanation and a
  concrete fix;
* :mod:`defense.engine`    the matcher, with inline suppressions;
* :mod:`defense.secrets`   credentials committed to the repository;
* :mod:`defense.deps`      dependency versions and known vulnerabilities;
* :mod:`defense.webcheck`  passive review of a live site's headers, cookies,
  TLS certificate and error output (no injection payloads are sent);
* :mod:`defense.hardening` a review checklist plus ready-to-adapt server, WAF
  and database-privilege rules;
* :mod:`defense.scoring`   a grade and a short "fix these first" list;
* :mod:`defense.outputs`   SARIF, JUnit, Markdown, CSV, JSON and HTML reports;
* :mod:`defense.config`    ``.gensql-defense.json``, ignore rules, baselines.

Run it with ``python -m defense`` or through the menu in ``menu.py``.
"""

__version__ = "1.1.0"
__author__ = "Jeevraj"

__all__ = [
    "cli",
    "config",
    "deps",
    "engine",
    "hardening",
    "models",
    "outputs",
    "report",
    "rules",
    "scanner",
    "scoring",
    "secrets",
    "textutil",
    "webcheck",
]
