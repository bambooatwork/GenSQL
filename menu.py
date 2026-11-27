#!/usr/bin/env python
"""GenSQL menu - choose Attack (the existing engine) or Defense (your own code).

    python menu.py                  interactive menu
    python menu.py attack -u URL    run the GenSQL engine with these arguments
    python menu.py defense audit .  same as: python -m defense audit .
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

ATTACK_ENTRY = os.path.join(REPO_ROOT, "gensql.py")

USAGE = """usage:
  python menu.py                    interactive menu
  python menu.py attack [args]      run the GenSQL engine with these arguments
  python menu.py defense [args]     same as: python -m defense [args]
  python menu.py --help

Defense commands:
  python -m defense audit  <path>              static audit of your source code
  python -m defense web    <url>               passive check of your own website
  python -m defense harden <outdir>            hardening pack (checklist + rules)
  python -m defense all    --path P --url U    all three, with reports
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
    import argparse

    defaults = {
        "json": None,
        "html": None,
        "out": None,
        "min_severity": None,
        "quiet": False,
        "no_color": False,
        "exclude": None,
        "ext": None,
        "timeout": 10.0,
        "insecure": False,
        "path": None,
        "url": None,
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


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


def defense_menu():
    # type: () -> int
    while True:
        print("")
        print("Defense mode - checks for your own code and your own site")
        print("  1) Audit my source code for SQL injection")
        print("  2) Check my live website (passive, no payloads sent)")
        print("  3) Write the hardening pack (checklist, server and WAF rules)")
        print("  4) Run all three")
        print("  0) Back to the main menu")
        choice = _ask("Select [0-4]: ")

        if choice == "1":
            path = _ask("Path to your project (blank = current directory): ", os.getcwd())
            code = defense_cli.run_audit(path, _namespace())
            _pause(code)
        elif choice == "2":
            url = _ask("Site URL (e.g. https://example.com): ")
            if not url:
                print("No URL given, nothing to check.")
                continue
            code = defense_cli.run_web(url, _namespace())
            _pause(code)
        elif choice == "3":
            outdir = _ask("Folder for the pack (blank = hardening-pack): ", "hardening-pack")
            code = defense_cli.run_harden(outdir, _namespace())
            _pause(code)
        elif choice == "4":
            path = _ask("Path to your project (blank = current directory): ", os.getcwd())
            url = _ask("Site URL (blank = skip the website check): ")
            outdir = _ask("Folder for reports (blank = defense-report): ", "defense-report")
            code = defense_cli.run_all(
                _namespace(path=path, url=url or None, out=outdir)
            )
            _pause(code)
        elif choice in ("0", "b", "back", "q", "quit", "exit"):
            return 0
        elif choice == "":
            continue
        else:
            print("Not a valid option: %r" % choice)


def _pause(code):
    # type: (int) -> None
    print("")
    print("Exit code: %d (%s)" % (code, "findings to review" if code == 1 else "clean"))
    _ask("Press Enter to continue...")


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

    print(BANNER)
    while True:
        print("  1) Attack  - run the GenSQL scan engine")
        print("  2) Defense - find and fix weaknesses in your own code or site")
        print("  3) Exit")
        choice = _ask("Select [1-3]: ")
        if choice in ("1", "a", "attack"):
            attack_menu()
        elif choice in ("2", "d", "defense"):
            defense_menu()
        elif choice in ("3", "q", "quit", "exit"):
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
