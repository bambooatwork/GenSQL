#!/usr/bin/env python
"""The menu: defense checks, engine, manual mode, desktop app."""

import os
import shlex
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from defense import banner  # noqa: E402
from defense import cli as defense_cli  # noqa: E402
from defense import rules as rule_catalogue  # noqa: E402

ATTACK_ENTRY = os.path.join(REPO_ROOT, "gensql.py")
AUTHOR = "Jeevraj"
VERSION = "2.0"

USAGE = """usage:
  python3 gensql.py                 the menu (recommended)
  python3 gensql.py --menu          the same, explicitly
  python3 gensql.py -u URL [...]    command mode: the engine
  python3 gensql.py scan -u URL     the engine, by subcommand
  python3 gensql.py attack [...]    the engine, with arguments
  python3 gensql.py defense [...]   the defense CLI, with arguments
  python3 gensql.py learn           what the checks look for
  python3 gensql.py -h              short help; -hh for all engine options

Engine commands:
  python3 gensql.py scan   -u URL --batch          detect injection
  python3 gensql.py dump   -u URL --batch --dump   dump rows
  python3 gensql.py bypass -u URL --batch          get past a blocking WAF
  python3 gensql.py recon  -u URL --batch          find endpoints and params
  python3 gensql.py wizard                         guided questions
  python3 gensql.py -m urls.txt --batch            scan a list of URLs

Defense commands, if you prefer typing them:
  python3 -m defense quick   .                     code + secrets + dependencies
  python3 -m defense audit   .                     source code audit
  python3 -m defense secrets .                     credentials only
  python3 -m defense deps    . --online            dependency versions and CVEs
  python3 -m defense web     https://example.com   your own site
  python3 -m defense fix     . --apply             verified fixes
  python3 -m defense harden  ./hardening-pack      checklist, WAF, server, DB rules
  python3 -m defense rules   --explain RULE-ID     explain one rule
  python3 -m defense init    .                     config, baseline, CI workflow
  python3 -m defense version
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
        print("  1) Quick scan        code + secrets + dependencies, one grade")  # gensql-defense: ignore-line LOG-SENSITIVE-VALUE
        print("  2) Source audit      every rule, with reachability paths")
        print("  3) Secrets only      keys, tokens, passwords in the repo")  # gensql-defense: ignore-line LOG-SENSITIVE-VALUE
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


ATTACK_GOALS = [
    ("1", "Quick check", "is the URL injectable?  about 10 s", ["--batch"]),
    ("2", "Standard scan", "normal depth, safe payloads", ["--batch", "--level", "2", "--risk", "2"]),
    ("3", "Deep scan", "more parameters, slower", ["--batch", "--level", "4", "--risk", "2"]),
    ("4", "List databases", "database names only", ["--batch", "--dbs"]),
    ("5", "Dump one table", "you give the database and the table", None),
    ("6", "Dump everything", "every database, table and row", ["--batch", "--dump"]),
    ("7", "WAF bypass", "tamper chain collatediv,randomcase",
     ["--batch", "--tamper", "collatediv,randomcase"]),
    ("8", "Stealth scan", "slow and evasive", ["--batch", "--profile", "stealth"]),
    ("9", "Full pentest", "scan, dump and report", ["--batch", "--profile", "pentest"]),
    ("10", "Scan a URL list", "one URL per line in a file", None),
    ("11", "Own options", "type any engine option yourself", None),
]


def _ask_target():
    # type: () -> str
    while True:
        target = _ask("Target URL (blank = back): ")
        if not target:
            return ""
        if not target.lower().startswith(("http://", "https://")):
            target = "http://" + target
        return target


def _engine_call(arguments):
    # type: (list) -> int
    if not os.path.isfile(ATTACK_ENTRY):
        print("error: engine not found at %s" % ATTACK_ENTRY)
        return 2
    try:
        return subprocess.call([sys.executable, ATTACK_ENTRY] + list(arguments), cwd=REPO_ROOT)
    except KeyboardInterrupt:
        print("")
        return 130


def _run_engine(arguments):
    # type: (list) -> int
    """Show the exact command, then run it."""
    shown = "python3 gensql.py " + " ".join(shlex.quote(a) for a in arguments)
    print("")
    print("Command: %s" % shown)
    if not _ask("Run it now? [Y/n]: ").lower().startswith(("n", "no")):
        code = _engine_call(arguments)
        print("")
        print("Finished with exit code %d." % code)
    print("")
    print("The same command works in a terminal, from the repository folder.")
    _ask("Press Enter to continue...")
    return 0


def _extra_options(arguments):
    # type: (list) -> list
    """A few optional refinements, each one added only when filled in."""
    param = _ask("Test only one parameter (blank = all): ")
    if param:
        arguments += ["-p", param]
    cookie = _ask("Session cookie (blank = none): ")
    if cookie:
        arguments += ["--cookie", cookie]
    data = _ask("POST body, e.g. user=a&pass=b (blank = GET only): ")
    if data:
        arguments += ["-f", data]
    report = _ask("Save an HTML report to (blank = no): ")
    if report:
        arguments += ["--report", report]
    return arguments


def attack_menu():
    # type: () -> int
    print("")
    print("Attack engine - the scanner in this repository.")
    print("Only run it against systems you own or have written permission to test.")
    print("")
    target = _ask_target()
    if not target:
        return 0

    while True:
        print("")
        print("What do you want to do?")
        for key, name, note, _ in ATTACK_GOALS:
            print("  %-2s) %-16s %s" % (key, name, note))
        print("  0)  Back")
        choice = _ask("Select [0-11]: ")
        if choice in ("0", "", "b", "back", "q"):
            return 0

        goal = dict((key, (name, args)) for key, name, _, args in ATTACK_GOALS).get(choice)
        if goal is None:
            print("Not a valid option: %r" % choice)
            continue
        name, extra = goal

        if name == "Dump one table":
            database = _ask("Database name (blank = current): ")
            table = _ask("Table name: ")
            if not table:
                print("A table name is needed.")
                continue
            extra = ["--batch"]
            if database:
                extra += ["-D", database]
            extra += ["-T", table, "--dump"]
        elif name == "Scan a URL list":
            path = _ask("File with one URL per line: ")
            if not path or not os.path.isfile(path):
                print("That file was not found.")
                continue
            extra = ["--batch", "-m", path]
        elif name == "Own options":
            line = _ask("Options (without the words python3 gensql.py): ")
            try:
                extra = shlex.split(line)
            except ValueError as error:
                print("error: could not parse those options (%s)" % error)
                continue
            if not extra:
                continue

        if extra in (None, []):
            continue
        arguments = ["-u", target] + list(extra)
        if "-m" not in arguments:
            arguments = _extra_options(arguments)
        _run_engine(arguments)
        if not _ask("Scan another way? [y/N]: ").lower().startswith("y"):
            return 0


def manual_menu():
    # type: () -> int
    print("")
    print("Manual mode - type a command, get the same output as the terminal.")
    print("Defense commands:")  # gensql-defense: ignore-line LOG-SENSITIVE-VALUE
    print("  quick .            audit . --reachable-only     secrets .")  # gensql-defense: ignore-line LOG-SENSITIVE-VALUE
    print("  deps . --online    web https://your-site.com    fix . --apply")
    print("  rules --search jwt harden ./pack                version")
    print("Engine commands:")
    print("  scan -u http://site/page?id=1        dump -u URL")
    print("  bypass -u URL                        recon -u URL")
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
        for prefix in ("python3 gensql.py ", "python gensql.py ", "python3 -m defense ",
                       "python -m defense ", "defense ", "gensql-defense "):
            if line.startswith(prefix):
                line = line[len(prefix):]
                break
        try:
            arguments = shlex.split(line)
        except ValueError as error:
            print("could not parse that (%s)" % error)
            continue
        if arguments and arguments[0].lower() in ("scan", "dump", "bypass", "recon", "wizard"):
            print("Running: gensql.py %s" % " ".join(arguments))
            _engine_call(arguments)
        elif arguments and arguments[0].lower().startswith(("http://", "https://")):
            print("Running: gensql.py -u %s" % arguments[0])
            _engine_call(["-u", arguments[0]] + arguments[1:])
        else:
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

    banner.play()
    print("   GenSQL %s - built by %s" % (VERSION, AUTHOR))
    print("")

    while True:
        print("  1) Defense        audit your own code and your own website")
        print("  2) Attack engine  guided scan: pick a goal, answer a few questions")
        print("  3) Manual mode    type defense or engine commands yourself")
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
