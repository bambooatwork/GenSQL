#!/usr/bin/env python3
"""Load the generated ModSecurity rules in a real Apache to prove they compile.

ModSecurity compiles every rule pattern when Apache reads the config. A bad escape
in a pattern makes ``apache2 -t`` fail, so this check turns that failure into a CI
failure. The rules come from ``defense.hardening.MODSECURITY_RULES``, the same text
that ``python -m defense harden`` writes.

Exit codes:
    0  the rules loaded (apache2 printed "Syntax OK")
    1  the rules did not load
    2  Apache or mod_security2 is not installed, so nothing was checked

Point the check at a non-standard install with MODSEC_APACHE2 (the binary) and
MODSEC_MODULES (the directory that holds mod_security2.so and an MPM module).
"""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from defense import hardening  # noqa: E402

MODULE_DIRS = (
    "/usr/lib/apache2/modules",
    "/usr/lib64/httpd/modules",
    "/usr/lib/httpd/modules",
    "/usr/libexec/apache2",
)


def find_apache2():
    override = os.environ.get("MODSEC_APACHE2")
    if override:
        return override if os.path.isfile(override) and os.access(override, os.X_OK) else None
    return shutil.which("apache2") or (
        "/usr/sbin/apache2" if os.path.isfile("/usr/sbin/apache2") else None
    )


def find_module_dir():
    override = os.environ.get("MODSEC_MODULES")
    if override:
        return override if os.path.isdir(override) else None
    for path in MODULE_DIRS:
        if os.path.isfile(os.path.join(path, "mod_security2.so")):
            return path
    return None


def build_conf(tmpdir, module_dir, rules_path):
    mpm = None
    for name in ("mod_mpm_event.so", "mod_mpm_prefork.so", "mod_mpm_worker.so"):
        if os.path.isfile(os.path.join(module_dir, name)):
            mpm = name
            break
    if mpm is None:
        return None
    lines = [
        "ServerRoot " + tmpdir,
        "ServerName localhost",
        "PidFile " + os.path.join(tmpdir, "httpd.pid"),
        "ErrorLog " + os.path.join(tmpdir, "error.log"),
        "Listen 127.0.0.1:18099",
        "LoadModule %s_module %s" % (mpm[len("mod_"):-len(".so")], os.path.join(module_dir, mpm)),
    ]
    # ModSecurity asks for the unique_id module; some builds have it statically.
    unique_id = os.path.join(module_dir, "mod_unique_id.so")
    if os.path.isfile(unique_id):
        lines.append("LoadModule unique_id_module " + unique_id)
    lines += [
        "LoadModule security2_module " + os.path.join(module_dir, "mod_security2.so"),
        "Include " + rules_path,
        "",
    ]
    return "\n".join(lines)


def check(rules=None):
    """Return (exit code, output text) for the generated rule file."""
    apache2 = find_apache2()
    if not apache2:
        return 2, "apache2 not found: install Apache and mod_security2 to run this check"
    module_dir = find_module_dir()
    if not module_dir:
        return 2, "mod_security2.so not found: install libapache2-mod-security2 to run this check"

    rules = hardening.MODSECURITY_RULES if rules is None else rules
    tmpdir = tempfile.mkdtemp(prefix="gensql-modsec-")
    try:
        rules_path = os.path.join(tmpdir, "modsecurity-sqli.conf")
        with open(rules_path, "w", encoding="utf-8") as handle:
            handle.write(rules)
        conf = build_conf(tmpdir, module_dir, rules_path)
        if conf is None:
            return 2, "no Apache MPM module found in " + module_dir
        conf_path = os.path.join(tmpdir, "httpd.conf")
        with open(conf_path, "w", encoding="utf-8") as handle:
            handle.write(conf)
        proc = subprocess.run(
            [apache2, "-f", conf_path, "-t"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        output = proc.stdout.decode("utf-8", "replace").strip()
        return (0 if proc.returncode == 0 else 1), output
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def main():
    code, output = check()
    print(output)
    if code == 0:
        print("ModSecurity loaded the GenSQL rules without error.")
    elif code == 1:
        print("ERROR: ModSecurity could not load the GenSQL rules.")
    return code


if __name__ == "__main__":
    sys.exit(main())
