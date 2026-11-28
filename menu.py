#!/usr/bin/env python
"""GenSQL menu - choose Attack (the existing engine) or Defense (your own code).

    python menu.py                       interactive menu
    python menu.py attack -u URL         run the GenSQL engine with these arguments
    python menu.py defense audit .       same as: python -m defense audit .
    python menu.py defense web URL
    python menu.py learn                 what the checks mean
    python menu.py --help

Attack mode hands your arguments to the engine already in this repository and
changes nothing in it.  Defense mode is implemented in the ``defense`` package.
"""

import os
import shlex
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from defense import cli as defense_cli  # noqa: E402
from defense import rules as rule_catalogue  # noqa: E402

ATTACK_ENTRY = os.path.join(REPO_ROOT, "gensql.py")

USAGE = """usage:
  python menu.py                       interactive menu
  python menu.py attack [args]         run the GenSQL engine with these arguments
  python menu.py defense [args]        same as: python -m defense [args]
  python menu.py learn                 explain what the defense checks look for
  python menu.py --help

Defense commands (no menu needed):
  python -m defense audit   <path>              source code: SQL injection, secrets, patterns
  python -m defense secrets <path>              credentials only
  python -m defense deps    <path> [--online]   dependency versions and known CVEs
  python -m defense web     <url>               passive check of your own website
  python -m defense harden  <dir>               checklist, WAF and server rules
  python -m defense all     --path P --url U    everything, with reports
  python -m defense init    <dir>               config, baseline and CI workflow
"""

BANNER = r"""
   ____             ____  _   _
  / ___| ___ _ __  / ___|| | | |
 | |  _ / _ \ '_ \ \___ \| | | |
 | |_| |  __/ | | | ___) | |_| |
  \____|\___|_| |_||____/ \__, |
                          |___/
  GenSQL - choose a mode
"""

LEARN = """What the defense checks look for, in plain words

  SQL injection      A query built by pasting a value into the string. The fix
                     is always the same: placeholders, and the value sent
                     separately (a prepared statement).

  Command injection  A shell command built the same way. Pass an argument list
                     instead of a shell string.

  Secrets            A key, password or token written in the code. If it was
                     ever pushed, treat it as stolen and rotate it.

  XSS                Text from a user written into the page as HTML. Escape it,
                     or set it as text, never as markup.

  Unsafe patterns    pickle, yaml.load, eval, unserialize, ObjectInputStream -
                     ways to turn data into running code.

  Cryptography       MD5/SHA-1 for security, AES-ECB, TLS verification turned
                     off, tokens made from Math.random.

  Configuration      Debug mode on, wildcard CORS, weak SECRET_KEY, CSRF off,
                     session cookies without Secure/HttpOnly/SameSite.

  Headers (web)      CSP, HSTS, X-Content-Type-Options, Referrer-Policy,
                     Permissions-Policy, cookie flags, TLS version and expiry.

  Dependencies       A library version with a published CVE, or a range that
                     lets any version install.

Every finding says what it means and how to fix it. To read one in full:

  python -m defense rules --explain CODE-EVAL-PY

Nothing here attacks anything: the code checks read files on disk, and the
website check sends ordinary requests only.
"""


def _ask(prompt, default=""):
    # type: (str, str) -> str
    try:
        value = input(prompt).strip()
    except EOFError:
        print("")
        raise SystemExit(0)
    return value or default


def _namespace(**kwargs):
    # type: (**object) -> object
    return defense_cli._defaults(**kwargs)


def run_attack(arguments):
    # type: (list) -> int
    """Hand the arguments to the existing engine, unmodified."""
    if not os.path.isfile(ATTACK_ENTRY):
        print("error: engine not found at %s" % ATTACK_ENTRY)
        return 2
    command = [sys.executable, ATTACK_ENTRY] + list(arguments)
    print("Running: %s %s" % (os.path.basename(ATTACK_ENTRY), " ".join(arguments)))
    try:
        return subprocess.call(command, cwd=REPO_ROOT)
    except KeyboardInterrupt:
        print("")
        return 130
    except OSError as error:
        print("error: could not start the engine (%s)" % error)
        return 2


def attack_menu():
    # type: () -> int
    print("")
    print("Attack mode runs the GenSQL engine already in this repository, unchanged.")
    print("Use it only on systems you own or have written permission to test.")
    print("")
    answer = _ask("Target URL, or extra GenSQL arguments (blank = GenSQL wizard): ")
    if not answer:
        return run_attack(["--wizard"])
    if answer.lower().startswith(("http://", "https://")):
        return run_attack(["-u", answer])
    try:
        return run_attack(shlex.split(answer))
    except ValueError as error:
        print("error: could not parse those arguments (%s)" % error)
        return 2


def _pause(code):
    # type: (int) -> None
    verdict = {
        0: "nothing at or above your fail-on level",
        1: "findings to review - open the report and start with 'Fix these first'",
        2: "the check could not run - see the message above",
    }.get(code, "")
    print("")
    print("Exit code: %d (%s)" % (code, verdict))
    _ask("Press Enter to continue...")


def _call(function, *args, **kwargs):
    # type: (object, *object, **object) -> int
    """Run a defense command; a bad option or config must not kill the menu."""
    try:
        return int(function(*args, **kwargs) or 0)
    except SystemExit as exit_error:
        return int(exit_error.code) if isinstance(exit_error.code, int) else 2
    except Exception as error:  # noqa: BLE001 - show it, keep the menu alive
        print("error: %s: %s" % (type(error).__name__, error))
        return 2


def _project_path(prompt="Path to your project (blank = current directory): "):
    # type: (str) -> str
    return _ask(prompt, os.getcwd())


def _ask_preset():
    # type: () -> object
    ans = _ask("Preset [1=Beginner (top 10 + fixes), 2=Pro (all + parallel + strict), 3=Standard]: ", "1")
    return {"1": "beginner", "b": "beginner", "beginner": "beginner",
            "2": "pro", "p": "pro", "pro": "pro"}.get(ans.lower(), None)


def defense_menu():
    # type: () -> int
    while True:
        print("")
        print("Defense mode - checks for your own code and your own site")
        print("  1) Quick scan          - code + secrets + dependencies (recommended)")
        print("  2) Source code only    - SQL injection, secrets, risky patterns")
        print("  3) Secrets only        - keys, tokens, passwords in the repo")
        print("  4) Dependencies        - versions with known CVEs (local or OSV online)")
        print("  5) My website          - passive check, no payloads sent")
        print("  6) Hardening pack      - checklist, WAF, server and DB rules")
        print("  7) Everything          - all of the above, with full reports")
        print("  8) Set up CI           - config, baseline and GitHub workflow")
        print("  9) Look up a rule      - explain or search any finding/rule ID")
        print(" 10) Learn               - what the checks mean")
        print("  0) Back to the main menu")
        choice = _ask("Select [0-10]: ")

        if choice == "1":
            path = _project_path()
            preset = _ask_preset()
            outdir = _ask("Report folder (blank = none): ")
            online = _ask("Check CVEs & versions online too? [y/N]: ").lower().startswith("y")
            code = _call(
                defense_cli.run_quick,
                path,
                _namespace(out=outdir or None, online=online, preset=preset),
            )
            _pause(code)
        elif choice == "2":
            path = _project_path()
            preset = _ask_preset()
            cat = _ask("Filter category (blank = all, e.g. Injection, Cryptography, Secrets): ")
            outdir = _ask("Report folder (blank = none): ")
            code = _call(
                defense_cli.run_audit,
                path,
                _namespace(
                    out=outdir or None,
                    preset=preset,
                    category=[cat] if cat else None,
                ),
            )
            _pause(code)
        elif choice == "3":
            path = _project_path()
            outdir = _ask("Report folder (blank = none): ")
            code = _call(defense_cli.run_secrets, path, _namespace(out=outdir or None))
            _pause(code)
        elif choice == "4":
            path = _project_path()
            online = _ask("Query OSV CVEs & newest releases online? [y/N]: ").lower().startswith("y")
            code = _call(defense_cli.run_deps, path, _namespace(online=online))
            _pause(code)
        elif choice == "5":
            url = _ask("Site URL (e.g. https://example.com): ")
            if not url:
                print("No URL given, nothing to check.")
                continue
            insecure = _ask("Allow self-signed TLS certs for local/dev site? [y/N]: ").lower().startswith("y")
            html = _ask("Write an HTML report to (blank = none): ")
            code = _call(
                defense_cli.run_web,
                url,
                _namespace(html=html or None, insecure=insecure),
            )
            _pause(code)
        elif choice == "6":
            outdir = _ask("Folder for the pack (blank = hardening-pack): ", "hardening-pack")
            code = _call(defense_cli.run_harden, outdir, _namespace())
            _pause(code)
        elif choice == "7":
            path = _project_path()
            url = _ask("Site URL (blank = skip the website check): ")
            preset = _ask_preset()
            outdir = _ask("Report folder (blank = defense-report): ", "defense-report")
            online = _ask("Check CVEs & versions online too? [y/N]: ").lower().startswith("y")
            code = _call(
                defense_cli.run_all,
                _namespace(path=path, url=url or None, out=outdir, preset=preset, online=online),
            )
            _pause(code)
        elif choice == "8":
            path = _project_path()
            code = _call(defense_cli.run_init, _namespace(directory=path))
            _pause(code)
        elif choice == "9":
            query = _ask("Rule ID to explain (e.g. SQLI-STRING-BUILD), keyword to search, or blank to list all: ")
            if query and ("-" in query or query.upper() in rule_catalogue.RULES_BY_ID or query.upper() in rule_catalogue.EXTRA_EXPLANATIONS):
                code = _call(defense_cli.run_rules, _namespace(explain=query))
                if code != 0:
                    code = _call(defense_cli.run_rules, _namespace(search=query))
            else:
                code = _call(defense_cli.run_rules, _namespace(search=query or None))
            _ask("Press Enter to continue...")
        elif choice == "10":
            print("")
            print(LEARN)
            catalogue = rule_catalogue.catalogue()
            print("%d rules in the catalogue:" % len(catalogue))
            for category in rule_catalogue.CATEGORIES:
                count = len([r for r in catalogue if r.category == category])
                print("  %-16s %d" % (category, count))
            print("")
            _ask("Press Enter to continue...")
        elif choice in ("0", "b", "back", "q", "quit", "exit"):
            return 0
        elif choice == "":
            continue
        else:
            print("Not a valid option: %r" % choice)


def main(argv=None):
    # type: (list) -> int
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if argv and argv[0] in ("attack", "1"):
        return run_attack(argv[1:])
    if argv and argv[0] in ("defense", "2"):
        return defense_cli.main(argv[1:]) if len(argv) > 1 else defense_menu()
    if argv and argv[0] in ("learn", "3"):
        print(LEARN)
        return 0

    print(BANNER)
    while True:
        print("  1) Attack  - run the GenSQL scan engine")
        print("  2) Defense - find and fix weaknesses in your own code or site")
        print("  3) Learn   - what the checks look for")
        print("  4) Exit")
        choice = _ask("Select [1-4]: ")
        if choice in ("1", "a", "attack"):
            attack_menu()
        elif choice in ("2", "d", "defense"):
            defense_menu()
        elif choice in ("3", "l", "learn"):
            print("")
            print(LEARN)
            _ask("Press Enter to continue...")
        elif choice in ("4", "q", "quit", "exit"):
            print("Bye.")
            return 0
        elif choice == "":
            continue
        else:
            print("Not a valid option: %r" % choice)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("")
        sys.exit(130)
