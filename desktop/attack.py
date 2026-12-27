"""The attack engine behind the window. No tkinter, so it is testable headless.

The engine is a separate program (`gensql.py`). This module builds its command
line, runs it, streams the output, and reads the findings out of that output.
"""

import os
import queue
import re
import shlex
import signal
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from typing import Dict, List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE_NAME = "gensql.py"

# One entry per button in the window: key, label, note, default arguments.
GOALS = (
    ("quick", "Quick check", "is the URL injectable?  about 10 s", ("--batch",)),
    ("standard", "Standard scan", "normal depth, safe payloads", ("--batch", "--level", "2", "--risk", "2")),
    ("deep", "Deep scan", "more parameters, slower", ("--batch", "--level", "4", "--risk", "2")),
    ("dbs", "List databases", "database names only", ("--batch", "--dbs")),
    ("table", "Dump a table", "you give the database and the table", ("--batch", "--dump")),
    ("dump", "Dump everything", "every database, table and row", ("--batch", "--dump")),
    ("bypass", "WAF bypass", "collatediv and randomcase tamper chain",
     ("--batch", "--auto-bypass", "--tamper", "collatediv,randomcase")),
    ("stealth", "Stealth scan", "slow and evasive", ("--batch", "--profile", "stealth")),
    ("pentest", "Full pentest", "scan, dump and report", ("--batch", "--profile", "pentest")),
    ("own", "Own options", "type any engine option yourself", ("--batch",)),
)

GOAL_LABELS = dict((key, label) for key, label, _, _ in GOALS)
GOAL_KEYS = tuple(key for key, _, _, _ in GOALS)

LEVELS = ("1", "2", "3", "4", "5")
RISKS = ("1", "2", "3")
TECHNIQUES = ("", "B", "E", "U", "Q", "T", "BE", "BEUSTQ")
DBMS_CHOICES = ("", "MySQL", "PostgreSQL", "Microsoft SQL Server", "Oracle", "SQLite")

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CLOCK = re.compile(r"^\[\d{2}:\d{2}:\d{2}\]\s*")


def strip_ansi(text):
    # type: (str) -> str
    """Remove colour codes so the window shows plain text."""
    return ANSI.sub("", text)


def engine_path(root=None):
    # type: (Optional[str]) -> str
    """Where the engine lives, for the source tree and for a frozen build."""
    base = root or ROOT
    if getattr(sys, "frozen", False):
        beside = os.path.dirname(os.path.abspath(sys.executable))
        for candidate in (
            os.path.join(beside, ENGINE_NAME),
            os.path.join(beside, "gensql-cli"),
            os.path.join(beside, "gensql-cli.exe"),
        ):
            if os.path.isfile(candidate):
                return candidate
        return ""
    return os.path.join(base, ENGINE_NAME)


def engine_available(root=None):
    # type: (Optional[str]) -> bool
    return bool(engine_path(root)) and os.path.isfile(engine_path(root))


@dataclass
class AttackRequest:
    """One run of the engine, as the window describes it."""

    goal: str = "quick"
    url: str = ""
    authorised: bool = False
    method: str = "GET"
    data: str = ""
    cookie: str = ""
    header: str = ""
    param: str = ""
    level: str = ""
    risk: str = ""
    technique: str = ""
    tamper: str = ""
    proxy: str = ""
    dbms: str = ""
    database: str = ""
    table: str = ""
    extra: str = ""
    report: str = ""
    timeout: float = 0.0


@dataclass
class AttackResult:
    lines: List[str] = field(default_factory=list)
    summary: Dict[str, object] = field(default_factory=dict)
    exit_code: int = 0
    cancelled: bool = False
    command: List[str] = field(default_factory=list)


def _add(args, flag, value=None):
    # type: (List[str], str, Optional[str]) -> None
    """Add an option, or replace the value the chosen goal already set."""
    if flag in args:
        if value is None:
            return
        index = args.index(flag) + 1
        if index < len(args):
            args[index] = str(value)
        else:
            args.append(str(value))
        return
    if value is None:
        args.append(flag)
    else:
        args.extend([flag, str(value)])


def _normalise_url(url):
    # type: (str) -> str
    url = (url or "").strip()
    if not url:
        raise ValueError("enter the target address first")
    if not re.match(r"(?i)^https?://", url):
        url = "http://" + url
    return url


def build_command(request, python=None, engine=None):
    # type: (AttackRequest, Optional[str], Optional[str]) -> List[str]
    """Turn the window's choices into the engine command line."""
    if request.goal not in GOAL_KEYS:
        raise ValueError("unknown goal %r" % request.goal)
    if not request.authorised:
        raise ValueError("tick the permission box before you run a scan")

    url = _normalise_url(request.url)
    executable = python or sys.executable
    script = engine or engine_path()
    if not script:
        raise ValueError(
            "the attack engine is not next to this build; run the app from the source folder"
        )
    if not os.path.isfile(script):
        raise ValueError("the attack engine is missing: %s" % script)

    if getattr(sys, "frozen", False) and python is None:
        if script.lower().endswith(".py"):
            # the packaged app runs the bundled engine through its own binary
            args = [sys.executable, "--engine", "-u", url]
        else:
            args = [script, "-u", url]
    else:
        args = [executable, script, "-u", url]
    args.extend(dict((key, extra) for key, _, _, extra in GOALS)[request.goal])

    if request.goal == "table" and not (request.table or "").strip():
        raise ValueError("enter the table name for 'Dump a table'")
    if request.goal == "own":
        text = (request.extra or "").strip()
        if not text:
            raise ValueError("type the options for 'Own options'")
        try:
            chosen = shlex.split(text)
        except ValueError as error:
            raise ValueError("could not read those options: %s" % error)
        if any(part in ("--wizard", "-w") for part in chosen):
            raise ValueError("the wizard needs a terminal; use the choices in the window instead")
        args.extend(chosen)
        return args

    method = (request.method or "GET").strip().upper()
    if method == "POST" and not (request.data or "").strip():
        raise ValueError("POST needs a request body, for example user=admin&pass=x")
    if (request.data or "").strip():
        _add(args, "-f", request.data.strip())

    if (request.param or "").strip():
        _add(args, "-p", request.param.strip())
    if (request.cookie or "").strip():
        _add(args, "--cookie", request.cookie.strip())
    for header in (request.header or "").replace("\\n", "\n").splitlines():
        if header.strip():
            args.extend(["-H", header.strip()])
    if (request.proxy or "").strip():
        _add(args, "--proxy", request.proxy.strip())
    if (request.dbms or "").strip():
        _add(args, "--dbms", request.dbms.strip())
    if (request.technique or "").strip():
        _add(args, "--technique", request.technique.strip().upper())
    if (request.tamper or "").strip():
        _add(args, "--tamper", request.tamper.strip())
    if (request.level or "").strip() and request.level.strip() in LEVELS:
        _add(args, "--level", request.level.strip())
    if (request.risk or "").strip() and request.risk.strip() in RISKS:
        _add(args, "--risk", request.risk.strip())
    if (request.database or "").strip() and request.goal == "table":
        args.extend(["-D", request.database.strip()])
    if (request.table or "").strip() and request.goal == "table":
        args.extend(["-T", request.table.strip()])
    if (request.report or "").strip():
        _add(args, "--report", request.report.strip())
    return args


def command_text(command):
    # type: (List[str]) -> str
    """The command as you would type it, for the Copy button."""
    return " ".join(shlex.quote(part) for part in command)


# ── reading the output ───────────────────────────────────────────────────────

def summarise(lines):
    # type: (List[str]) -> Dict[str, object]
    """Pull the useful facts out of the engine output."""
    found = {
        "parameter": "",
        "types": [],
        "titles": [],
        "payloads": [],
        "dbms": "",
        "banner": "",
        "technology": "",
        "requests": 0,
        "errors": [],
        "vulnerable": False,
    }
    for raw in lines:
        line = strip_ansi(raw).strip()
        if not line:
            continue
        message = CLOCK.sub("", line)
        body = re.sub(r"^\[\s*[+~!\-]+\s*\]\s*", "", message)

        match = re.match(r"^Parameter:\s*(\S+)(?:\s*\(([A-Z]+)\))?", body)
        if match:
            found["parameter"] = match.group(1)
            continue
        if body.startswith("Type:"):
            value = body[len("Type:"):].strip()
            if value:
                found["types"].append(value)
            continue
        if body.startswith("Title:"):
            value = body[len("Title:"):].strip()
            if value:
                found["titles"].append(value)
            continue
        if body.startswith("Payload:"):
            found["payloads"].append(body[len("Payload:"):].strip())
            continue

        match = re.match(r"^back-end DBMS:\s*(.+)$", body)
        if match:
            found["dbms"] = match.group(1).strip()
            continue
        match = re.search(r"the back-end DBMS is (.+)$", body)
        if match:
            found["dbms"] = found["dbms"] or match.group(1).strip()
            continue
        match = re.match(r"^banner:\s*'?(.+?)'?$", body)
        if match:
            found["banner"] = match.group(1).strip()
            continue
        match = re.match(r"^web application technology:\s*(.+)$", body)
        if match:
            found["technology"] = match.group(1).strip()
            continue
        match = re.search(r"total of (\d+) HTTP\(s\) requests", body)
        if match:
            found["requests"] = int(match.group(1))
            continue

        if (
            "identified the following injection point" in body
            or "resumed the following injection point" in body
            or "is vulnerable" in body
            or "[CONFIRMED]" in body
            or re.search(r"appears to be '.+?' injectable", body)
            or re.search(r"' is '.+?' injectable", body)
        ):
            found["vulnerable"] = True

        if "[ERROR]" in message or "[CRITICAL]" in message:
            text = re.sub(r"^\[(ERROR|CRITICAL)\]\s*", "", body).strip()
            # A WAF notice is information: the engine carries on after it.
            if "WAF/IPS" in text and "heuristics detected" in text:
                continue
            if text and text not in found["errors"]:
                found["errors"].append(text)
    return found


def finding_rows(summary):
    # type: (Dict[str, object]) -> List[Tuple[str, str]]
    """The findings table, as label and detail pairs."""
    rows = []
    if summary.get("parameter"):
        rows.append(("Parameter", str(summary["parameter"])))
    for value in summary.get("types") or []:
        rows.append(("Injection", str(value)))
    for value in summary.get("titles") or []:
        rows.append(("Technique", str(value)))
    for value in summary.get("payloads") or []:
        rows.append(("Payload", str(value)))
    if summary.get("dbms"):
        rows.append(("Database", str(summary["dbms"])))
    if summary.get("banner"):
        rows.append(("Banner", str(summary["banner"])))
    if summary.get("technology"):
        rows.append(("Web server", str(summary["technology"])))
    if summary.get("requests"):
        rows.append(("Requests", "%d" % summary["requests"]))
    for value in summary.get("errors") or []:
        rows.append(("Problem", str(value)))
    return rows


def verdict(summary, cancelled=False, exit_code=0):
    # type: (Dict[str, object], bool, int) -> str
    if cancelled:
        return "Stopped."
    if summary.get("vulnerable"):
        kinds = summary.get("types") or []
        if kinds:
            return "SQL injection found (%s)." % ", ".join(str(k) for k in kinds)
        return "SQL injection found."
    errors = summary.get("errors") or []
    if errors:
        return "Finished with a problem: %s" % errors[0]
    if exit_code == 0:
        return "No SQL injection found."
    return "The engine reported a problem."


# ── running it ───────────────────────────────────────────────────────────────

def _stop(child):
    # type: (subprocess.Popen) -> None
    """Stop the engine and everything it started."""
    if child.poll() is not None:
        return
    try:
        if os.name != "nt":
            os.killpg(os.getpgid(child.pid), signal.SIGTERM)
        else:
            # The engine starts child processes; stop the whole tree, not just the parent.
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(child.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
            )
    except Exception:  # noqa: BLE001 - the process may already be gone
        try:
            child.terminate()
        except Exception:
            pass
    try:
        child.wait(timeout=5)
    except Exception:  # noqa: BLE001 - force it
        try:
            child.kill()
            child.wait(timeout=5)
        except Exception:
            pass


def run(request, emit=None, cancel=None, python=None, engine=None, cwd=None):
    # type: (AttackRequest, Optional[Callable[[str], None]], Optional[threading.Event], Optional[str], Optional[str], Optional[str]) -> AttackResult
    """Run one engine command and stream its output. Safe to call in a thread."""
    command = build_command(request, python=python, engine=engine)
    lines = []

    environment = os.environ.copy()
    environment["PYTHONUNBUFFERED"] = "1"
    environment.pop("PYTHONSTARTUP", None)
    environment.setdefault("PYTHONIOENCODING", "utf-8")

    options = {}
    if os.name != "nt":
        options["start_new_session"] = True
    else:
        # A separate process group, so Stop can reach the engine's children too.
        group_flag = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        if group_flag:
            options["creationflags"] = group_flag

    try:
        child = subprocess.Popen(
            command,
            cwd=cwd or ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            errors="replace",
            env=environment,
            **options
        )
    except OSError as error:
        raise ValueError("could not start the engine: %s" % error)

    stream = queue.Queue()

    def read():
        try:
            for chunk in child.stdout:
                stream.put(chunk)
        except Exception:  # noqa: BLE001 - a closed pipe just ends the read
            pass
        finally:
            try:
                child.stdout.close()
            except Exception:
                pass
            stream.put(None)

    threading.Thread(target=read, name="gensql-attack-reader", daemon=True).start()

    cancelled = False
    while True:
        try:
            chunk = stream.get(timeout=0.2)
        except queue.Empty:
            if cancel is not None and cancel.is_set():
                cancelled = True
                _stop(child)
                break
            continue
        if chunk is None:
            break
        text = strip_ansi(chunk.rstrip("\r\n"))
        lines.append(text)
        if emit is not None:
            emit(text)

    if cancel is not None and cancel.is_set() and not cancelled:
        cancelled = True
        _stop(child)

    try:
        exit_code = child.wait(timeout=10)
    except Exception:  # noqa: BLE001 - it was stopped above
        exit_code = 1

    summary = summarise(lines)
    summary["verdict"] = verdict(summary, cancelled=cancelled, exit_code=exit_code)
    return AttackResult(
        lines=lines,
        summary=summary,
        exit_code=exit_code,
        cancelled=cancelled,
        command=command,
    )
