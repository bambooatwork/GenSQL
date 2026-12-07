#!/usr/bin/env python
"""GenSQL - the menu.

    python gensql.py            the menu
    python gensql.py -u URL     straight to the engine, exactly as before
    python gensql.py --menu     the menu, explicitly

Built by Jeevraj.

Three ways to work, all from this one entry point:

* pick from the menu, with prompts and defaults;
* type the command yourself in manual mode;
* open the desktop window.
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
AUTHOR = "Jeevraj"
VERSION = "2.0"

USAGE = """usage:
  python gensql.py                 the menu (recommended)
  python gensql.py --menu          the same, explicitly
  python gensql.py -u URL [...]    go straight to the engine
  python gensql.py attack [...]    the engine, with arguments
  python gensql.py defense [...]   the defense CLI, with arguments
  python gensql.py learn           what the checks look for
  python gensql.py --help

Defense commands, if you prefer typing them:
  python -m defense quick   .                     code + secrets + dependencies
  python -m defense audit   .                     source code audit
  python -m defense secrets .                     credentials only
  python -m defense deps    . --online            dependency versions and CVEs
  python -m defense web     https://example.com   your own site
  python -m defense fix     . --apply             verified fixes
  python -m defense harden  ./hardening-pack      checklist, WAF, server, DB rules
  python -m defense rules   --explain RULE-ID     explain one rule
  python -m defense init    .                     config, baseline, CI workflow
  python -m defense version
"""

BANNER = r"""
   ____             ____  _   _
  / ___| ___ _ __  / ___|| | | |
 | |  _ / _ \ '_ \ \___ \| | | |
 | |_| |  __/ | | | ___) | |_| |
  \____|\___|_| |_||____/ \__, |
                          |___/
"""

LEARN = """What the checks look for, in plain words

  Injection      A query or command built by pasting a value into a string. The
                 fix is always the same: placeholders, value sent separately.
  Secrets        A key, password or token written in the code. If it was ever
                 pushed, treat it as stolen and rotate it.
  Supply chain   A GitHub Action pinned to a tag instead of a commit, a remote
                 script piped into a shell, a credential in a workflow file.
  AI             User input pasted into a model prompt, or model output fed to
                 eval/exec - prompt injection that turns into code execution.
  Cryptography   MD5/SHA-1 for security, AES-ECB, TLS verification off, tokens
                 made from Math.random, TLS 1.0 still enabled.
  Configuration  Debug mode, wildcard CORS, placeholder SECRET_KEY, CSRF off,
                 session cookies without Secure/HttpOnly/SameSite.
  Exposure       Secrets written to logs, environment dumps, credentials in
                 comments.

Every finding says what it means and how to fix it. Read one in full with:

  python -m defense rules --explain CODE-EVAL-PY
"""


def _ask(prompt, default=""):
    # type: (str, str) -> str
    try:
        value = input(prompt).strip()
    except EOFError:
        print("")
        raise SystemExit(0)
    return value or default


def _call(function, *args, **kwargs):
    # type: (object, *object, **object) -> int
    """Run a command; a bad option or config must not kill the menu."""
    try:
        return int(function(*args, **kwargs) or 0)
    except SystemExit as exit_error:
        return int(exit_error.code) if isinstance(exit_error.code, int) else 2
    except KeyboardInterrupt:
        print("")
        return 130
    except Exception as error:  # noqa: BLE001 - shown, never swallowed
        print("error: %s: %s" % (type(error).__name__, error))
        return 2


def _namespace(**kwargs):
    # type: (**object) -> object
    return defense_cli._defaults(**kwargs)


def _pause(code):
    # type: (int) -> None
    verdict = {
        0: "nothing at or above your fail-on level",
        1: "findings to review - start with 'Fix these first'",
        2: "the check could not run - see the message above",
    }.get(code, "")
    print("")
    print("Exit code: %d (%s)" % (code, verdict))
    _ask("Press Enter to continue...")


# ── the three modes ─────────────────────────────────────────────────────────

def defense_menu():
    # type: () -> int
    while True:
        print("")
        print("Defense - checks for your own code and your own site")
        print("  1) Quick scan        code + secrets + dependencies, one grade")
        print("  2) Source audit      every rule, with reachability paths")
        print("  3) Secrets only      keys, tokens, passwords in the repo")
        print("  4) Dependencies      versions with known CVEs")
        print("  5) My website        passive check, no payloads sent")
        print("  6) Fix what is safe  rewrite, verify, show the diff")
        print("  7) Hardening pack    checklist, WAF, server and DB rules")
        print("  8) Rule browser      explain or search any rule")
        print("  9) Set up CI         config, baseline, GitHub workflow")
        print(" 10) Learn             what the checks mean")
        print("  0) Back")
        choice = _ask("Select [0-10]: ")

        if choice == "1":
            path = _ask("Project folder (blank = current): ", os.getcwd())
            preset = _ask("Preset [1=Beginner  2=Pro  3=Standard] (blank=Standard): ")
            outdir = _ask("Save reports to (blank = none): ")
            online = _ask("Check versions online too? [y/N]: ").lower().startswith("y")
            key = {"1": "beginner", "2": "pro", "3": ""}.get(preset, "")
            _pause(_call(defense_cli.run_quick, path,
                         _namespace(out=outdir or None, online=online, preset=key)))
        elif choice == "2":
            path = _ask("Project folder (blank = current): ", os.getcwd())
            outdir = _ask("Save reports to (blank = none): ")
            only = _ask("Only what user input can reach? [y/N]: ").lower().startswith("y")
            _pause(_call(defense_cli.run_audit, path,
                         _namespace(out=outdir or None, reachable_only=only)))
        elif choice == "3":
            path = _ask("Project folder (blank = current): ", os.getcwd())
            _pause(_call(defense_cli.run_secrets, path, _namespace()))
        elif choice == "4":
            path = _ask("Project folder (blank = current): ", os.getcwd())
            online = _ask("Query OSV and the registries? [y/N]: ").lower().startswith("y")
            _pause(_call(defense_cli.run_deps, path, _namespace(online=online)))
        elif choice == "5":
            url = _ask("Site address (your own site): ")
            if not url:
                print("No address given.")
                continue
            html = _ask("Write an HTML report to (blank = none): ")
            _pause(_call(defense_cli.run_web, url, _namespace(html=html or None)))
        elif choice == "6":
            path = _ask("Project folder (blank = current): ", os.getcwd())
            print("")
            print("Dry run first: nothing is written. Add --apply when you are happy.")
            _pause(_call(defense_cli.run_fix, path, _namespace()))
            if _ask("Apply the safe fixes now? [y/N]: ").lower().startswith("y"):
                _pause(_call(defense_cli.run_fix, path, _namespace(apply=True)))
        elif choice == "7":
            outdir = _ask("Folder for the pack (blank = hardening-pack): ", "hardening-pack")
            _pause(_call(defense_cli.run_harden, outdir, _namespace()))
        elif choice == "8":
            term = _ask("Rule id to explain, a keyword to search, or blank to list: ")
            if term and "-" in term.upper():
                _pause(_call(defense_cli.run_rules, _namespace(explain=term)))
            else:
                _pause(_call(defense_cli.run_rules, _namespace(search=term or None)))
        elif choice == "9":
            path = _ask("Project folder (blank = current): ", os.getcwd())
            _pause(_call(defense_cli.run_init, _namespace(directory=path)))
        elif choice == "10":
            print("")
            print(LEARN)
            print("%d rules in the catalogue:" % len(rule_catalogue.catalogue()))
            for category in rule_catalogue.CATEGORIES:
                count = len([r for r in rule_catalogue.catalogue() if r.category == category])
                print("  %-16s %d" % (category, count))
            _ask("Press Enter to continue...")
        elif choice in ("0", "b", "back", "q", "quit", "exit"):
            return 0
        elif choice == "":
            continue
        else:
            print("Not a valid option: %r" % choice)


def attack_menu():
    # type: () -> int
    print("")
    print("Attack engine - the scanner in this repository.")
    print("Only run it against systems you own or have written permission to test.")
    print("Type a target URL, or any options the engine accepts (python gensql.py -h).")
    print("")
    answer = _ask("Target URL or arguments (blank = the engine's own wizard): ")
    if not answer:
        arguments = ["--wizard"]
    elif answer.lower().startswith(("http://", "https://")):
        arguments = ["-u", answer]
    else:
        try:
            arguments = shlex.split(answer)
        except ValueError as error:
            print("error: could not parse those arguments (%s)" % error)
            return 2

    if not os.path.isfile(ATTACK_ENTRY):
        print("error: engine not found at %s" % ATTACK_ENTRY)
        return 2

    print("")
    print("Running: %s %s" % (os.path.basename(ATTACK_ENTRY), " ".join(arguments)))
    try:
        return subprocess.call([sys.executable, ATTACK_ENTRY] + arguments, cwd=REPO_ROOT)
    except KeyboardInterrupt:
        print("")
        return 130


def manual_menu():
    # type: () -> int
    print("")
    print("Manual mode - type a command, get the same output as the terminal.")
    print("Start with the command name, for example:")
    print("  quick .            audit . --reachable-only     secrets .")
    print("  deps . --online    web https://your-site.com    fix . --apply")
    print("  rules --search jwt harden ./pack                version")
    print("Type 'help' for the full list, 'back' to leave manual mode.")
    while True:
        try:
            line = input("\ngensql> ").strip()
        except EOFError:
            print("")
            return 0
        if not line:
            continue
        if line in ("back", "exit", "quit", "q"):
            return 0
        if line in ("help", "?", "-h", "--help"):
            print(USAGE)
            continue
        # let people paste the full command if they prefer
        for prefix in ("python -m defense ", "python3 -m defense ", "defense ", "gensql-defense "):
            if line.startswith(prefix):
                line = line[len(prefix):]
                break
        try:
            arguments = shlex.split(line)
        except ValueError as error:
            print("could not parse that (%s)" % error)
            continue
        _call(defense_cli.main, arguments)


def desktop_app():
    # type: () -> int
    try:
        import tkinter  # noqa: F401
    except Exception:
        print("")
        print("This Python has no tkinter, so the window cannot open.")
        print("Install the python.org build of Python 3, or on macOS: brew install python-tk@3.12")
        _ask("Press Enter to continue...")
        return 2
    launcher = os.path.join(REPO_ROOT, "gensql_gui.py")
    if not os.path.isfile(launcher):
        print("error: %s is missing" % launcher)
        return 2
    return subprocess.call([sys.executable, launcher], cwd=REPO_ROOT)


def about():
    # type: () -> None
    print("")
    print("  GenSQL %s - built by %s" % (VERSION, AUTHOR))
    print("")
    print("  Security toolkit: a defense suite that audits your own code and")
    print("  website, and a scanner for systems you are authorised to test.")
    print("")
    print("  %d rules across %d categories, reachability analysis, verified"
          % (len(rule_catalogue.catalogue()), len(rule_catalogue.CATEGORIES)))
    print("  autofix, a passive site check, a dependency audit and a hardening pack.")
    print("")
    print("  Free and open source, GPL-2.0. No account, no telemetry: the code")
    print("  checks read files on disk, and the website check sends three ordinary")
    print("  requests to the one address you give it.")
    _ask("Press Enter to continue...")


def main(argv=None):
    # type: (list) -> int
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if argv and argv[0] in ("attack", "1"):
        return _attack_with(argv[1:])
    if argv and argv[0] in ("defense", "2"):
        return defense_cli.main(argv[1:]) if len(argv) > 1 else defense_menu()
    if argv and argv[0] in ("learn", "3"):
        print(LEARN)
        return 0

    print(BANNER)
    print("   GenSQL %s - built by %s" % (VERSION, AUTHOR))
    print("")

    while True:
        print("  1) Defense        audit your own code and your own website")
        print("  2) Attack engine  scan a target you are allowed to test")
        print("  3) Manual mode    type the commands yourself")
        print("  4) Desktop app    open the graphical window")
        print("  5) Learn          what the checks look for")
        print("  6) About")
        print("  0) Exit")
        choice = _ask("Select [0-6]: ")

        if choice in ("1", "d", "defense"):
            defense_menu()
        elif choice in ("2", "a", "attack"):
            attack_menu()
        elif choice in ("3", "m", "manual"):
            manual_menu()
        elif choice in ("4", "g", "gui", "desktop"):
            desktop_app()
        elif choice in ("5", "l", "learn"):
            print("")
            print(LEARN)
            _ask("Press Enter to continue...")
        elif choice in ("6", "about"):
            about()
        elif choice in ("0", "q", "quit", "exit"):
            print("Bye.")
            return 0
        elif choice == "":
            continue
        else:
            print("Not a valid option: %r" % choice)


def _attack_with(arguments):
    # type: (list) -> int
    """Hand the arguments to the engine, unmodified."""
    if not os.path.isfile(ATTACK_ENTRY):
        print("error: engine not found at %s" % ATTACK_ENTRY)
        return 2
    print("Running: %s %s" % (os.path.basename(ATTACK_ENTRY), " ".join(arguments)))
    try:
        return subprocess.call([sys.executable, ATTACK_ENTRY] + list(arguments), cwd=REPO_ROOT)
    except KeyboardInterrupt:
        print("")
        return 130


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("")
        sys.exit(130)
