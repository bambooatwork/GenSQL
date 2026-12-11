"""Plain-payload vs tamper-chain matrix for the CRS lab, PL1 to PL4.

Run after run_lab.sh. For each paranoia level and each body type (GET, form,
JSON) it sends a false and a true comparison, plain and through the
collatediv+randomcase chain, and prints the status, the row count and any
94xxx CRS rule ids that fired.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
LAB_ROOT = os.environ.get("LAB_ROOT", "/tmp/waf")
LOG_DIR = os.path.join(LAB_ROOT, "logs")
PORTS = [(1, 8080), (2, 8081), (3, 8082), (4, 8083)]

sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tamper"))
from tamper.collatediv import tamper as collatediv  # noqa: E402
from tamper.randomcase import tamper as randomcase  # noqa: E402
from lib.core.data import kb  # noqa: E402

kb.keywords = set(
    _.strip().upper()
    for _ in open(os.path.join(REPO, "data", "txt", "keywords.txt"))
    if _.strip()
)

H = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}
PAYLOADS = {
    "false-1cmp": "luther' AND 4137=9275",
    "true-1cmp": "luther' AND 4137=4137",
    "false-2cmp": "luther' AND 4137=9275 AND (8642=8642",
    "true-2cmp": "luther' AND 4137=4137 AND (8642=8642",
}


def send(port, value, mode):
    if mode == "get":
        url = "http://127.0.0.1:%d/name?name=%s" % (port, urllib.parse.quote(value))
        req = urllib.request.Request(url, headers=H)
    elif mode == "form":
        data = urllib.parse.urlencode({"name": value}).encode()
        req = urllib.request.Request(
            "http://127.0.0.1:%d/name" % port,
            data=data,
            headers=dict(H, **{"Content-Type": "application/x-www-form-urlencoded"}),
        )
    else:
        data = json.dumps({"name": value}).encode()
        req = urllib.request.Request(
            "http://127.0.0.1:%d/name" % port,
            data=data,
            headers=dict(H, **{"Content-Type": "application/json"}),
        )
    try:
        r = urllib.request.urlopen(req, timeout=15)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def rule_ids(pl):
    ids = set()
    for name in ("error-pl%d.log" % pl, "audit-pl%d.log" % pl):
        try:
            txt = open(os.path.join(LOG_DIR, name), errors="replace").read()
        except OSError:
            continue
        ids |= set(re.findall(r'\[id "(\d+)"\]', txt))
        ids |= set(re.findall(r'"id":\s*"(\d+)"', txt))
    return sorted(i for i in ids if i.startswith("94"))


def rows_of(body):
    try:
        parsed = json.loads(body)
    except Exception:
        return "?"
    if isinstance(parsed, list) and any(isinstance(r, dict) and "error" in r for r in parsed):
        return "err"
    return len(parsed) if isinstance(parsed, list) else "?"


def main():
    for pl, port in PORTS:
        for mode in ("get", "form", "json"):
            for label, raw in PAYLOADS.items():
                chain = randomcase(collatediv(raw))
                out = {}
                for kind, val in (("plain", raw), ("chain", chain)):
                    for plog in ("error-pl%d.log" % pl, "audit-pl%d.log" % pl):
                        try:
                            open(os.path.join(LOG_DIR, plog), "w").close()
                        except OSError:
                            pass
                    st, body = send(port, val, mode)
                    time.sleep(0.3)
                    out[kind] = (st, rows_of(body), rule_ids(pl))
                print(
                    "PL%d %-4s %-10s plain=%s/%s chain=%s/%s rules=%s"
                    % (
                        pl,
                        mode,
                        label,
                        out["plain"][0],
                        out["plain"][1],
                        out["chain"][0],
                        out["chain"][1],
                        ",".join(out["chain"][2]) or "none",
                    )
                )


if __name__ == "__main__":
    main()
