"""The rule catalogue: what the audit looks for and how to explain it."""

from dataclasses import dataclass, field
from typing import Dict, Tuple

from defense.models import Severity

PY = ("python",)
PHP = ("php",)
JS = ("javascript",)
JAVA = ("java",)
CS = ("csharp",)
RB = ("ruby",)
GO = ("go",)
PERL = ("perl",)
CONF = ("text",)

OWASP_INJECTION = "A03:2021 Injection"
OWASP_CRYPTO = "A02:2021 Cryptographic Failures"
OWASP_CONFIG = "A05:2021 Security Misconfiguration"
OWASP_AUTH = "A07:2021 Identification and Authentication Failures"
OWASP_ACCESS = "A01:2021 Broken Access Control"
OWASP_INTEGRITY = "A08:2021 Software and Data Integrity Failures"
OWASP_COMPONENTS = "A06:2021 Vulnerable and Outdated Components"
OWASP_LOGGING = "A09:2021 Security Logging and Monitoring Failures"
OWASP_SSRF = "A10:2021 Server-Side Request Forgery"


@dataclass(frozen=True)
class Rule:
    """One pattern to look for, with everything needed to explain and fix it."""

    id: str
    title: str
    severity: str
    category: str
    detail: str
    fix: str
    pattern: str
    languages: Tuple[str, ...] = ()
    scope: str = "line"          # "line" or "window" (statement spanning lines)
    cwe: str = ""
    owasp: str = ""
    refs: Tuple[str, ...] = ()
    negative: str = ""           # if this also matches, the line is fine
    hint: str = ""               # cheap substring test before the regex
    hints: Tuple[str, ...] = ()  # any-of substring test for multi-branch rules
    in_comments: bool = False    # rule looks for problems inside comments
    tags: Tuple[str, ...] = field(default_factory=tuple)


def _r(**kwargs):
    return Rule(**kwargs)


RULES = (
    # ── Injection ────────────────────────────────────────────────────────────
    _r(
        id="CMD-OS-SYSTEM",
        title="Operating system command built from a value",
        severity=Severity.HIGH,
        category="Injection",
        detail="A shell command is passed to the operating system. If any part of "
               "it comes from a user, they can append their own command with "
               "characters like ; or && and it will run with your app's rights.",
        fix="Call the program directly with an argument list instead of a shell: "
            "subprocess.run(['ls', '-l', path], shell=False) in Python, or "
            "proc_open with an array in PHP. Validate the value against a strict "
            "allow-list first.",
        pattern=r"\b(?:os\.system|os\.popen|commands\.getoutput|shell_exec|passthru)\s*\(",
        languages=PY + PHP,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="(",
    ),
    _r(
        id="CMD-SHELL-TRUE",
        title="subprocess runs through a shell",
        severity=Severity.HIGH,
        category="Injection",
        detail="shell=True hands the whole string to /bin/sh, so shell "
               "metacharacters in the string are interpreted, not treated as data.",
        fix="Pass a list and keep shell=False: "
            "subprocess.run(['git', 'log', '-n', str(count)], check=True).",
        pattern=r"subprocess\.(?:run|call|check_output|check_call|Popen)\s*\([^)]{0,200}?shell\s*=\s*True",
        languages=PY,
        scope="window",
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="shell",
    ),
    _r(
        id="CMD-RUNTIME-EXEC",
        title="Runtime.exec() starts an external program",
        severity=Severity.HIGH,
        category="Injection",
        detail="Runtime.exec parses the string itself, so user input can add "
               "arguments or a second command.",
        fix="Use ProcessBuilder with a String array of separate arguments, and "
            "validate each argument.",
        pattern=r"Runtime\.getRuntime\(\)\s*\.exec\s*\(",
        languages=JAVA,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="exec(",
    ),
    _r(
        id="CMD-CHILD-PROCESS",
        title="Node child_process.exec runs a shell command",
        severity=Severity.HIGH,
        category="Injection",
        detail="child_process.exec runs its string through a shell, so any "
               "interpolated value can escape into a second command.",
        fix="Use execFile or spawn with an argument array: "
            "execFile('git', ['log', '-n', String(count)]).",
        pattern=r"child_process\.(?:exec|execSync)\s*\(",
        languages=JS,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="exec",
    ),
    _r(
        id="CODE-EVAL-PY",
        title="eval() turns text into running code",
        severity=Severity.HIGH,
        category="Injection",
        detail="eval executes whatever string it is given. Any value that reaches "
               "it is effectively a way to run code on your server.",
        fix="Parse the data instead: int(), float(), json.loads(), or ast.literal_eval "
            "for simple literals. If you need a mapping, use a dict lookup.",
        pattern=r"\beval\s*\(",
        languages=PY,
        cwe="CWE-95",
        owasp=OWASP_INJECTION,
        hint="eval(",
    ),
    _r(
        id="CODE-EXEC-PY",
        title="exec() runs arbitrary statements",
        severity=Severity.HIGH,
        category="Injection",
        detail="exec compiles and runs a block of code from a string. With any "
               "user input in that string, the attacker runs their own code.",
        fix="Replace it with an explicit function call or a dispatch table of "
            "allowed actions; never build code from data.",
        pattern=r"\bexec\s*\(",
        languages=PY,
        cwe="CWE-95",
        owasp=OWASP_INJECTION,
        hint="exec(",
    ),
    _r(
        id="CODE-EVAL-JS",
        title="eval() executes a string as JavaScript",
        severity=Severity.HIGH,
        category="Injection",
        detail="eval runs its argument as code in the page or on the server, so "
               "any value that reaches it can execute.",
        fix="Use JSON.parse for data, and a real function or lookup object for "
            "behaviour.",
        pattern=r"\beval\s*\(",
        languages=JS,
        cwe="CWE-95",
        owasp=OWASP_INJECTION,
        hint="eval(",
    ),
    _r(
        id="CODE-NEW-FUNCTION",
        title="new Function() compiles a string into code",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="new Function behaves like eval: the string becomes executable "
               "code, and it is blocked by a strict CSP.",
        fix="Define the function in your source and pass data as arguments.",
        pattern=r"\bnew\s+Function\s*\(",
        languages=JS,
        cwe="CWE-95",
        owasp=OWASP_INJECTION,
        hint="function",
    ),
    _r(
        id="XSS-INNERHTML",
        title="innerHTML writes HTML into the page",
        severity=Severity.HIGH,
        category="Injection",
        detail="Assigning to innerHTML parses the value as HTML, so a <script> or "
               "an onerror attribute in the data runs in the visitor's browser.",
        fix="Use textContent for text, or sanitise with DOMPurify.sanitize() before "
            "assigning HTML.",
        pattern=r"\.innerHTML\s*\+?=",
        languages=JS,
        cwe="CWE-79",
        owasp=OWASP_INJECTION,
        hint="innerHTML",
    ),
    _r(
        id="XSS-DOCUMENT-WRITE",
        title="document.write writes HTML into the page",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="document.write parses its argument as HTML, so injected markup "
               "becomes part of the page.",
        fix="Build DOM nodes with createElement and textContent instead.",
        pattern=r"document\.write(?:ln)?\s*\(",
        languages=JS,
        cwe="CWE-79",
        owasp=OWASP_INJECTION,
        hint="document.write",
    ),
    _r(
        id="XSS-REACT-HTML",
        title="dangerouslySetInnerHTML bypasses React escaping",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="React escapes text automatically; this prop turns that off and "
               "injects raw HTML.",
        fix="Render text as children, or sanitise with DOMPurify first.",
        pattern=r"dangerouslySetInnerHTML",
        languages=JS,
        cwe="CWE-79",
        owasp=OWASP_INJECTION,
        hint="dangerouslySetInnerHTML",
    ),
    _r(
        id="XSS-TEMPLATE-SAFE",
        title="Markup is marked safe for the template engine",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="mark_safe, Markup() and the |safe filter switch off HTML escaping, "
               "so any value in them can inject markup and scripts.",
        fix="Leave escaping on. If you must allow some HTML, sanitise it with "
            "bleach.clean() (Python) or DOMPurify (JavaScript) first.",
        pattern=r"(?:\|\s*safe\b|mark_safe\s*\(|Markup\s*\()",
        languages=PY,
        cwe="CWE-79",
        owasp=OWASP_INJECTION,
        hints=("safe", "markup("),
    ),
    _r(
        id="XSS-ECHO-INPUT",
        title="Request value echoed straight into the page",
        severity=Severity.HIGH,
        category="Injection",
        detail="Outputting $_GET/$_POST without escaping lets the visitor's own "
               "input become HTML or script in the page.",
        fix="Escape on output: htmlspecialchars($value, ENT_QUOTES, 'UTF-8').",
        pattern=r"\b(?:echo|print|printf)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)",
        languages=PHP,
        cwe="CWE-79",
        owasp=OWASP_INJECTION,
        hint="$_",
    ),
    _r(
        id="PHP-INCLUDE-INPUT",
        title="File include chosen by the request",
        severity=Severity.CRITICAL,
        category="Injection",
        detail="include/require with a request value lets an attacker load a file "
               "of their choosing, including one they uploaded, which runs as code.",
        fix="Map a page parameter to a fixed list of files: "
            "$pages = ['home' => 'home.php']; include $pages[$page] ?? 'home.php';",
        pattern=r"\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)",
        languages=PHP,
        cwe="CWE-98",
        owasp=OWASP_INJECTION,
        hints=("include", "require"),
    ),
    _r(
        id="PHP-FILE-READ-INPUT",
        title="File path taken straight from the request",
        severity=Severity.HIGH,
        category="Injection",
        detail="Reading a file by a request value allows path traversal: "
               "../../etc/passwd or ../../.env leaves your directory.",
        fix="Resolve the path, then confirm it stays inside the allowed folder "
            "(realpath() + str_starts_with), or map names to fixed files.",
        pattern=r"\b(?:file_get_contents|fopen|readfile|file|unlink|copy)\s*\(\s*\$_(?:GET|POST|REQUEST)",
        languages=PHP,
        cwe="CWE-22",
        owasp=OWASP_ACCESS,
        hint="$",
    ),
    _r(
        id="PATH-TRAVERSAL-JOIN",
        title="File path built from request data",
        severity=Severity.HIGH,
        category="Injection",
        detail="Joining a user value onto a directory lets ../ climb out of it, so "
               "the request can read files you never meant to serve.",
        fix="Use os.path.basename() on the name, then check that "
            "os.path.realpath(target).startswith(os.path.realpath(base_dir)).",
        pattern=r"os\.path\.join\([^)]{0,120}?(?:request\.|input\s*\(|\$_GET|sys\.argv)",
        languages=PY,
        cwe="CWE-22",
        owasp=OWASP_ACCESS,
        hint="join(",
    ),
    _r(
        id="OPEN-FILE-FROM-INPUT",
        title="File opened using request or argv data",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="A path that comes from outside lets the caller choose which file "
               "is opened, which can expose configuration or keys.",
        fix="Allow only known names, or confine the path to one directory with a "
            "realpath check.",
        pattern=r"\bopen\s*\(\s*(?:request\.|input\s*\(|sys\.argv)",
        languages=PY,
        cwe="CWE-22",
        owasp=OWASP_ACCESS,
        hint="open(",
    ),
    _r(
        id="DESERIALIZE-PICKLE",
        title="pickle/marshal data is deserialised",
        severity=Severity.CRITICAL,
        category="Injection",
        detail="Unpickling data runs code embedded in it. Anything an attacker "
               "can write to that stream becomes remote code execution.",
        fix="Use JSON for data you exchange. If you must pickle, sign it with "
            "hmac and verify before loading, and never unpickle untrusted input.",
        pattern=r"\b(?:pickle|cPickle|_pickle|dill|marshal)\.loads?\s*\(",
        languages=PY,
        cwe="CWE-502",
        owasp=OWASP_INTEGRITY,
        hint="load",
    ),
    _r(
        id="DESERIALIZE-YAML",
        title="yaml.load without a safe loader",
        severity=Severity.HIGH,
        category="Injection",
        detail="yaml.load can construct Python objects from the document, so a "
               "crafted YAML file can execute code.",
        fix="Use yaml.safe_load(), or pass Loader=yaml.SafeLoader.",
        pattern=r"\byaml\.load\s*\(",
        languages=PY,
        cwe="CWE-502",
        owasp=OWASP_INTEGRITY,
        negative=r"safe_load|Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe|Base)Loader",
        hint="yaml.load",
    ),
    _r(
        id="DESERIALIZE-PHP",
        title="unserialize() on untrusted data",
        severity=Severity.HIGH,
        category="Injection",
        detail="PHP unserialize can trigger magic methods and object injection, "
               "which often ends in code execution or file writes.",
        fix="Use json_decode for data exchange, and pass "
            "['allowed_classes' => false] if you must unserialize.",
        pattern=r"\bunserialize\s*\(",
        languages=PHP,
        cwe="CWE-502",
        owasp=OWASP_INTEGRITY,
        hint="unserialize",
    ),
    _r(
        id="DESERIALIZE-JAVA",
        title="ObjectInputStream reads serialised objects",
        severity=Severity.HIGH,
        category="Injection",
        detail="Java deserialisation can build arbitrary object graphs and run "
               "gadget chains, one of the most exploited server-side bugs.",
        fix="Do not deserialise untrusted bytes. Use JSON with a fixed schema, or "
            "set an ObjectInputFilter allow-list.",
        pattern=r"new\s+ObjectInputStream\s*\(",
        languages=JAVA,
        cwe="CWE-502",
        owasp=OWASP_INTEGRITY,
        hint="ObjectInputStream",
    ),
    _r(
        id="SSTI-RENDER-STRING",
        title="Template rendered from a string",
        severity=Severity.HIGH,
        category="Injection",
        detail="Rendering a template built at runtime lets a value in it become "
               "template syntax, which can read server files and run code.",
        fix="Render a template file from disk, and pass user values as variables "
            "so they stay data.",
        pattern=r"render_template_string\s*\(|Template\s*\([^)]{0,80}\)\s*\.render\s*\(",
        languages=PY,
        cwe="CWE-1336",
        owasp=OWASP_INJECTION,
        hint="render",
    ),
    _r(
        id="XXE-PARSER",
        title="XML parsed without disabling external entities",
        severity=Severity.HIGH,
        category="Injection",
        detail="An XML parser that resolves external entities will fetch files or "
               "URLs named in the document (XXE), which can leak data or reach "
               "internal services.",
        fix="Use defusedxml in Python. In Java, set "
            "factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true).",
        pattern=r"\b(?:etree|ElementTree|minidom|xml\.sax|pulldom)\.(?:parse|fromstring)\s*\(",
        languages=PY,
        cwe="CWE-611",
        owasp=OWASP_INJECTION,
        negative=r"defusedxml",
        hints=("parse", "fromstring"),
    ),
    _r(
        id="XXE-JAVA-FACTORY",
        title="DocumentBuilderFactory without DOCTYPE protection",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="The default Java XML factory resolves external entities, which "
               "allows XXE unless the DOCTYPE feature is turned off.",
        fix="Disable the feature before parsing: "
            "dbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true).",
        pattern=r"DocumentBuilderFactory\.newInstance\s*\(\s*\)",
        languages=JAVA,
        scope="window",
        cwe="CWE-611",
        owasp=OWASP_INJECTION,
        negative=r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING",
        hint="DocumentBuilderFactory",
    ),
    _r(
        id="SSRF-REQUEST-FROM-INPUT",
        title="Outbound request to a URL from the request",
        severity=Severity.HIGH,
        category="Injection",
        detail="Fetching a URL supplied by the caller lets them reach internal "
               "addresses (169.254.169.254, localhost, your VPC) and read the "
               "response - the classic SSRF.",
        fix="Allow only https and a fixed list of hosts, resolve the host and "
            "reject private IP ranges before the request.",
        pattern=r"\b(?:requests|httpx)\.(?:get|post|put|request)\(\s*(?:request\.|input\s*\(|\$_GET)",
        languages=PY,
        cwe="CWE-918",
        owasp=OWASP_SSRF,
        hints=("requests.", "httpx."),
    ),
    _r(
        id="OPEN-REDIRECT",
        title="Redirect target taken from the request",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="Redirecting to a value from the query string lets an attacker use "
               "your domain to send people to a phishing page.",
        fix="Accept only relative paths, or compare the target against a fixed "
            "list of allowed hosts.",
        pattern=r"\bredirect\s*\(\s*(?:request\.(?:args|form|GET|POST|values)|params\[|\$_(?:GET|POST))",
        languages=PY + PHP,
        cwe="CWE-601",
        owasp=OWASP_ACCESS,
        hint="redirect",
    ),
    _r(
        id="NOSQL-OPERATOR-INJECTION",
        title="MongoDB operator passed through from input",
        severity=Severity.HIGH,
        category="Injection",
        detail="$where and $regex are executable query operators. Passing a request "
               "object straight into a query lets the caller add them.",
        fix="Cast each field to its expected type (String(req.body.user)) and "
            "build the filter from named fields only.",
        pattern=r"\$where\s*:|\{\s*\$regex\s*:",
        languages=JS,
        cwe="CWE-943",
        owasp=OWASP_INJECTION,
        hint="$",
    ),
    _r(
        id="HEADER-INJECTION",
        title="Response header set from request data",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="A value with a newline in it can split the response and add "
               "headers of the attacker's choosing.",
        fix="Strip CR and LF from any value used in a header, and keep to a "
            "known character set.",
        pattern=r"\b(?:set_header|add_header|header)\s*\([^)]{0,80}request\.(?:args|form|GET)",
        languages=PY,
        cwe="CWE-113",
        owasp=OWASP_INJECTION,
        hint="header",
    ),
    _r(
        id="ARCHIVE-EXTRACT-ALL",
        title="Archive extracted without checking member paths",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="extractall() writes wherever the archive says, so an entry named "
               "../../app.py overwrites your code (zip slip).",
        fix="Check each member name resolves inside the target folder before "
            "extracting.",
        pattern=r"\.extractall\s*\(",
        languages=PY,
        cwe="CWE-22",
        owasp=OWASP_ACCESS,
        hint="extractall",
    ),
    _r(
        id="CMD-OS-EXEC-FAMILY",
        title="Program executed through the exec/spawn family",
        severity=Severity.HIGH,
        category="Injection",
        detail="os.exec*/os.spawn* replace the running process with the named "
               "program. When the path or an argument comes from a user, they "
               "choose what runs, with your app's rights, and no shell "
               "metacharacter is needed.",
        fix="Call a fixed absolute path with an argument list, and validate "
             "every argument against an allow-list.",
        pattern=r"\bos\.(?:exec[a-z]*|spawn[a-z]*|posix_spawn)\s*\(",
        languages=PY,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hints=("exec", "spawn"),
    ),
    _r(
        id="CMD-ARG-INJECTION",
        title="Program chosen by a variable in an argument list",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="A list keeps the shell out of it, but the first element still "
               "selects the program: a user-controlled value there runs their "
               "binary, and later elements can inject arguments such as "
               "--config=.",
        fix="Hard-code the program path and pass only data as arguments: "
             "subprocess.run(['/usr/bin/git', 'log', '-n', str(count)]).",
        pattern=r"subprocess\.(?:run|call|check_output|check_call|Popen)\s*\(\s*\[\s*(?!sys\.executable|sys\.argv)[A-Za-z_]",
        negative=r"\[\s*(?-i:[A-Z][A-Z0-9_]{2,})\s*[,\]]",
        languages=PY,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="subprocess",
    ),
    _r(
        id="CMD-STRING-COMMAND",
        title="Command built as a string and run without a list",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="A string left at the discretion of the platform: on Windows "
               "subprocess hands it to cmd.exe even with shell=False, and a "
               "value concatenated in becomes part of the command line.",
        fix="Pass the program and its arguments as a list: "
             "subprocess.run(['git', 'log', '-n', str(count)]).",
        pattern=r"subprocess\.(?:run|call|check_output|check_call|Popen)\s*\(\s*[\"'][^\"']*[\"']\s*[%+]",
        languages=PY,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="subprocess",
    ),
    _r(
        id="CODE-DYNAMIC-IMPORT",
        title="Module imported from a built-up name",
        severity=Severity.HIGH,
        category="Injection",
        detail="__import__() and importlib.import_module() load and execute "
               "whatever module path they are given, so a user-controlled name "
               "loads a file of the attacker's choosing, which runs as code.",
        fix="Map the input to a fixed table of allowed modules, then call the "
             "known module directly.",
        pattern=r"(?:\b__import__\s*\(\s*(?![\"'])|importlib\.import_module\s*\(\s*(?![\"']))",
        languages=PY,
        cwe="CWE-95",
        owasp=OWASP_INJECTION,
        hint="import",
    ),
    _r(
        id="XPATH-INJECTION",
        title="XPath expression built from pieces",
        severity=Severity.HIGH,
        category="Injection",
        detail="xml.etree and lxml run any well-formed XPath they are given. An "
               "expression assembled with user values can be re-written to "
               "select other nodes, the classic way past XML-based access "
               "checks.",
        fix="Parameterise with XPath variables (findall(..., name=value)) or "
             "resolve the value in Python before matching.",
        pattern=r"\.xpath\s*\(\s*(?:f\s*[\"']|[\"'][^\"']*[\"']\s*[%+]|[^)]*\.format\s*\()",
        languages=PY,
        cwe="CWE-91",
        owasp=OWASP_INJECTION,
        hint="xpath",
    ),
    _r(
        id="SSRF-URLLIB-FROM-INPUT",
        title="urllib request to a URL from the request",
        severity=Severity.HIGH,
        category="Injection",
        detail="urllib.request.urlopen follows whatever URL it is handed, "
               "redirects included, so a caller-supplied address reaches "
               "internal services (169.254.169.254, localhost) from your "
               "server.",
        fix="Allow only https and a fixed list of hosts, resolve the host and "
             "reject private IP ranges before connecting.",
        pattern=r"urlopen\s*\(\s*(?:request\.|input\s*\(|\$_GET|params\[)",
        languages=PY + PHP,
        cwe="CWE-918",
        owasp=OWASP_SSRF,
        hint="url",
    ),
    _r(
        id="CMD-BACKTICK-RB",
        title="Shell command in Ruby backticks",
        severity=Severity.HIGH,
        category="Injection",
        detail="Backticks run their contents through the shell, so anything "
               "interpolated into them - #{} inside the string - runs as a "
               "command with the app's rights.",
        fix="Use system('cmd', arg) with separate arguments, or "
             "Open3.capture2 with an argument list.",
        pattern=r"`[^`\n]*#\{",
        languages=RB,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="`",
    ),
    _r(
        id="CMD-RB-SYSTEM-INTERP",
        title="Ruby system() with an interpolated command",
        severity=Severity.HIGH,
        category="Injection",
        detail="system, exec and spawn take a single string here, so a shell "
               "metacharacter in an interpolated value chains a second "
               "command.",
        fix="Pass the command and its arguments separately: "
             "system('git', 'log', '-n', n).",
        pattern=r"\b(?:system|exec|spawn)\s*\(\s*[\"'][^\"']*#\{",
        languages=RB,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        hint="system",
    ),
    _r(
        id="XSS-LOCATION-HREF",
        title="location.href / assign() set from a value",
        severity=Severity.MEDIUM,
        category="Injection",
        detail="Assigning a page-controlled value to location sends the "
               "visitor to an attacker's page - an open redirect from your "
               "domain - and a javascript: URL executes script in your origin.",
        fix="Validate the value: allow only relative paths and an allow-list "
             "of hosts, and reject anything starting with javascript:.",
        pattern=r"\blocation\s*\.\s*(?:href\s*=|assign\s*\(|replace\s*=)\s*(?:[A-Za-z_$][\w$.]*|[\"'][^\"']*[\"']\s*[%+])",
        languages=JS,
        cwe="CWE-79",
        owasp=OWASP_INJECTION,
        hint="location.",
    ),
    # ── Cryptography ─────────────────────────────────────────────────────────
    _r(
        id="CRYPTO-WEAK-HASH",
        title="MD5 or SHA-1 used",
        severity=Severity.MEDIUM,
        category="Cryptography",
        detail="MD5 and SHA-1 are broken for security use: collisions can be "
               "manufactured, so a signature or integrity check built on them "
               "cannot be trusted.",
        fix="Use SHA-256 or better for integrity (hashlib.sha256), and bcrypt, "
            "scrypt or argon2 for passwords - never a plain hash.",
        pattern=r"\b(?:md5|sha1)\s*\(|hashlib\.(?:md5|sha1)\b|getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']|createHash\s*\(\s*[\"'](?:md5|sha1)[\"']",
        cwe="CWE-327",
        owasp=OWASP_CRYPTO,
    ),
    _r(
        id="CRYPTO-PASSWORD-PLAIN-HASH",
        title="Password hashed with a general-purpose hash",
        severity=Severity.HIGH,
        category="Cryptography",
        detail="A fast hash like sha256 is brute-forced billions of times a second "
               "on a GPU, so stolen password hashes fall quickly.",
        fix="Use a password hash with a work factor: bcrypt (cost 12+), "
            "argon2id, or scrypt. Django's make_password and PHP's "
            "password_hash() already do this.",
        pattern=r"(?:password|passwd|pwd)[^\n]{0,40}(?:sha256|sha512|md5|sha1)\s*\(|(?:sha256|sha512|md5|sha1)\s*\([^)]{0,40}(?:password|passwd|pwd)",
        cwe="CWE-916",
        owasp=OWASP_CRYPTO,
        hints=("password", "passwd", "pwd"),
    ),
    _r(
        id="CRYPTO-ECB-MODE",
        title="AES in ECB mode",
        severity=Severity.MEDIUM,
        category="Cryptography",
        detail="ECB encrypts each block independently, so identical plaintext "
               "produces identical ciphertext and patterns survive encryption.",
        fix="Use an authenticated mode: AES-GCM (or ChaCha20-Poly1305), which also "
            "detects tampering.",
        pattern=r"AES\.MODE_ECB|AES/ECB|aes-\d+-ecb|['\"]ECB['\"]",
        cwe="CWE-327",
        owasp=OWASP_CRYPTO,
        hint="ecb",
    ),
    _r(
        id="CRYPTO-LEGACY-CIPHER",
        title="DES, 3DES or RC4 in use",
        severity=Severity.HIGH,
        category="Cryptography",
        detail="These ciphers have key sizes and designs that are no longer safe.",
        fix="Move to AES-256-GCM for data in transit at the application layer, "
            "and let TLS handle transport.",
        pattern=r"\bDES(?:ede)?\.new|\bARC4\.new|['\"]DES/|['\"]RC4",
        cwe="CWE-327",
        owasp=OWASP_CRYPTO,
        hints=("des", "arc4", "rc4"),
    ),
    _r(
        id="CRYPTO-TLS-VERIFY-OFF",
        title="TLS certificate verification disabled",
        severity=Severity.HIGH,
        category="Cryptography",
        detail="Turning verification off makes the connection encrypt to whoever "
               "answers, so a man in the middle can read and change the traffic.",
        fix="Remove the flag. If a private CA is involved, point at its "
            "certificate (verify='/path/ca.pem') instead of disabling checks.",
        pattern=r"verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['\"]?0|CERT_NONE|check_hostname\s*=\s*False",
        cwe="CWE-295",
        owasp=OWASP_CRYPTO,
        hints=("verify", "rejectunauthorized", "node_tls_reject_unauthorized", "cert_none", "check_hostname"),
    ),
    _r(
        id="CRYPTO-INSECURE-RANDOM",
        title="Predictable random used for a secret",
        severity=Severity.MEDIUM,
        category="Cryptography",
        detail="random/Math.random produce a predictable sequence, so tokens made "
               "from them can be guessed.",
        fix="Use the cryptographic source: secrets.token_urlsafe(32) in Python, "
            "crypto.randomBytes(32) in Node, random_bytes() in PHP.",
        pattern=r"(?:token|secret|nonce|otp|salt|session|reset|invite|api[_-]?key)[^\n]{0,60}(?:Math\.random\s*\(\)|\brandom\.(?:random|randint|choice|randrange|getrandbits)\s*\()",
        cwe="CWE-338",
        owasp=OWASP_CRYPTO,
        hint="random",
    ),
    _r(
        id="CRYPTO-HARDCODED-IV",
        title="Encryption IV or key written in the source",
        severity=Severity.MEDIUM,
        category="Cryptography",
        detail="A key or IV in the code is in every copy of the repository and "
               "every backup, and cannot be rotated without a release.",
        fix="Load the key from the environment or a secret manager, and generate "
            "a fresh random IV per message.",
        pattern=r"\b(?:iv|key)\s*=\s*b?[\"'][0-9a-fA-F]{16,}[\"']",
        cwe="CWE-321",
        owasp=OWASP_CRYPTO,
        hints=("iv", "key"),
    ),
    # ── Configuration ────────────────────────────────────────────────────────
    _r(
        id="CONFIG-DEBUG-TRUE",
        title="Debug mode turned on",
        severity=Severity.HIGH,
        category="Configuration",
        detail="Debug mode shows stack traces and source to visitors, and in some "
               "frameworks opens an interactive console on the error page.",
        fix="Drive it from the environment and default to off: "
            "DEBUG = os.environ.get('DEBUG') == '1'. Set FLASK_DEBUG=0 and "
            "APP_DEBUG=false in production.",
        pattern=r"\bDEBUG\s*=\s*True|app\.debug\s*=\s*True|debug\s*=\s*True\s*\)|['\"]debug['\"]\s*=>\s*true|debug\s*:\s*true|APP_DEBUG\s*=\s*true",
        cwe="CWE-489",
        owasp=OWASP_CONFIG,
        hint="debug",
    ),
    _r(
        id="CONFIG-CORS-WILDCARD",
        title="CORS allows every origin",
        severity=Severity.HIGH,
        category="Configuration",
        detail="With a wildcard origin, any website can call your API from a "
               "visitor's browser. With credentials allowed it becomes a way to "
               "read their data.",
        fix="List the exact origins you serve (allow_origins=['https://app.example.com']) "
            "and never combine a wildcard with credentials.",
        pattern=r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]|origin\s*:\s*['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*['\"]|CORS_ORIGIN_ALLOW_ALL\s*=\s*True",
        cwe="CWE-942",
        owasp=OWASP_CONFIG,
        hint="origin",
    ),
    _r(
        id="CONFIG-WEAK-SECRET-KEY",
        title="Placeholder secret key",
        severity=Severity.HIGH,
        category="Configuration",
        detail="A guessable SECRET_KEY lets an attacker forge session cookies and "
               "signed tokens, which is full account takeover.",
        fix="Generate a long random value once and load it from the environment: "
            "python -c \"import secrets;print(secrets.token_urlsafe(50))\".",
        pattern=r"(?:SECRET_KEY|APP_KEY|JWT_SECRET|SESSION_SECRET|API_SECRET)\s*[:=]\s*['\"](?:changeme|change-me|secret|dev|test|1234|password|django-insecure)",
        cwe="CWE-798",
        owasp=OWASP_CONFIG,
        hints=("secret", "app_key"),
    ),
    _r(
        id="CONFIG-ALLOWED-HOSTS-WILDCARD",
        title="Host header checking disabled",
        severity=Severity.MEDIUM,
        category="Configuration",
        detail="ALLOWED_HOSTS = ['*'] accepts any Host header, which enables host "
               "header injection and cache poisoning.",
        fix="List your real hostnames: ALLOWED_HOSTS = ['app.example.com'].",
        pattern=r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]",
        cwe="CWE-20",
        owasp=OWASP_CONFIG,
        hint="allowed_hosts",
    ),
    _r(
        id="CONFIG-VERBOSE-ERRORS",
        title="Errors printed to the client",
        severity=Severity.MEDIUM,
        category="Configuration",
        detail="Verbose errors tell an attacker the framework, the file paths and "
               "often the SQL that failed.",
        fix="Log errors server-side and return one generic message with an id the "
            "user can quote to support.",
        pattern=r"display_errors\s*=\s*(?:On|1|true)|error_reporting\s*\(\s*E_ALL|debug\.Debugger|PROPAGATE_EXCEPTIONS'\]\s*=\s*True",
        cwe="CWE-209",
        owasp=OWASP_CONFIG,
        hints=("display_errors", "error_reporting", "debugger", "propagate_exceptions"),
    ),
    _r(
        id="CONFIG-COOKIE-INSECURE",
        title="Session cookie without protection",
        severity=Severity.HIGH,
        category="Configuration",
        detail="A session cookie without Secure, HttpOnly and SameSite can be "
               "stolen over plain HTTP or read by injected JavaScript.",
        fix="Set SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, "
            "SESSION_COOKIE_SAMESITE='Lax' (and the equivalents in your framework).",
        pattern=r"SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False|httpOnly\s*:\s*false|CSRF_COOKIE_SECURE\s*=\s*False",
        cwe="CWE-614",
        owasp=OWASP_CONFIG,
        hints=("cookie", "httponly"),
    ),
    _r(
        id="CONFIG-CSRF-DISABLED",
        title="CSRF protection switched off",
        severity=Severity.HIGH,
        category="Configuration",
        detail="Without CSRF protection, another site can make a logged-in user's "
               "browser submit your forms for them.",
        fix="Keep CSRF protection on for cookie-based sessions. For an API with "
            "bearer tokens only, disable it on those routes alone.",
        pattern=r"csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*:\s*false",
        cwe="CWE-352",
        owasp=OWASP_CONFIG,
        hint="csrf",
    ),
    _r(
        id="CONFIG-SQL-ECHO",
        title="SQL statements echoed to the log",
        severity=Severity.LOW,
        category="Configuration",
        detail="Echoing queries writes parameter values, sometimes including "
               "passwords, into log files that are read by more people than the "
               "database is.",
        fix="Leave SQLALCHEMY_ECHO off outside local development.",
        pattern=r"SQLALCHEMY_ECHO\s*=\s*True|\.echo\s*=\s*True",
        cwe="CWE-532",
        owasp=OWASP_LOGGING,
        hint="echo",
    ),
    _r(
        id="CONFIG-BIND-ALL",
        title="Service listens on every interface",
        severity=Severity.INFO,
        category="Configuration",
        detail="Binding 0.0.0.0 exposes the port on every network the host is "
               "attached to, including ones you did not mean to share.",
        fix="Bind 127.0.0.1 when a reverse proxy is in front, and use the "
            "firewall to limit who reaches the port.",
        pattern=r"0\.0\.0\.0",
        cwe="CWE-1327",
        owasp=OWASP_CONFIG,
        hint="0.0.0.0",
    ),
    _r(
        id="CONFIG-WORLD-WRITABLE",
        title="Permissions set to 777",
        severity=Severity.MEDIUM,
        category="Configuration",
        detail="World-writable permissions let any user on the host change the "
               "file, including replacing it with their own code.",
        fix="Use the narrowest mode that works: 644 for files, 755 for "
            "directories, and an owner the service controls.",
        pattern=r"chmod\s*\(?[^)\n]{0,20}0?777|chmod\s+777",
        cwe="CWE-732",
        owasp=OWASP_CONFIG,
        hint="777",
    ),
    _r(
        id="CONFIG-TEMP-MKTEMP",
        title="tempfile.mktemp is racy",
        severity=Severity.MEDIUM,
        category="Configuration",
        detail="mktemp returns a name that is not yet created, so another process "
               "can create the file first and take over its contents.",
        fix="Use tempfile.NamedTemporaryFile or tempfile.mkstemp, which create the "
            "file atomically.",
        pattern=r"tempfile\.mktemp\s*\(",
        languages=PY,
        cwe="CWE-377",
        owasp=OWASP_CONFIG,
        hint="mktemp",
    ),
    _r(
        id="CONFIG-DOCUMENT-COOKIE",
        title="Cookie set from JavaScript",
        severity=Severity.LOW,
        category="Configuration",
        detail="A cookie written in JavaScript is readable by any script on the "
               "page, so one XSS steals it.",
        fix="Set session cookies from the server with HttpOnly, and keep secrets "
            "out of document.cookie.",
        pattern=r"document\.cookie\s*=",
        languages=JS,
        cwe="CWE-1004",
        owasp=OWASP_CONFIG,
        hint="document.cookie",
    ),
    _r(
        id="TRANSPORT-HTTP-URL",
        title="Plain HTTP URL in the code",
        severity=Severity.INFO,
        category="Configuration",
        detail="An http:// URL sends its request, headers and response in clear "
               "text and can be redirected by anyone on the path.",
        fix="Use https:// for every external call, and add HSTS on your own site.",
        pattern=r"['\"]http://",
        cwe="CWE-319",
        owasp=OWASP_CRYPTO,
        negative=r"localhost|127\.0\.0\.1|0\.0\.0\.0|example\.(?:com|org)|w3\.org|xmlns|schemas\.|purl\.org|creativecommons|apache\.org/licenses|gnu\.org",
        hint="http://",
    ),
    # ── Authentication ───────────────────────────────────────────────────────
    _r(
        id="AUTH-JWT-NO-VERIFY",
        title="JWT signature not verified",
        severity=Severity.CRITICAL,
        category="Authentication",
        detail="With verification off, anyone can mint a token with any claims, "
               "including an admin role, and the server will believe it.",
        fix="Always verify: jwt.decode(token, key, algorithms=['RS256']). Never "
            "accept the algorithm named in the token header.",
        pattern=r"verify_signature['\"]?\s*:\s*False|jwt\.decode\([^)]{0,120}verify\s*=\s*False|verify\s*=\s*False[^\n]{0,30}jwt",
        cwe="CWE-347",
        owasp=OWASP_AUTH,
        hint="verify",
    ),
    _r(
        id="AUTH-JWT-ALG-NONE",
        title="JWT 'none' algorithm accepted",
        severity=Severity.CRITICAL,
        category="Authentication",
        detail="Accepting alg=none means an unsigned token is treated as valid, so "
               "tokens can be forged.",
        fix="Pin one algorithm in the verify call and reject anything else.",
        pattern=r"algorithms\s*=\s*\[\s*['\"]none['\"]|algorithm\s*=\s*['\"]none['\"]",
        cwe="CWE-347",
        owasp=OWASP_AUTH,
        hint="none",
    ),
    _r(
        id="AUTH-HARDCODED-CREDENTIALS",
        title="Default or hardcoded login",
        severity=Severity.CRITICAL,
        category="Authentication",
        detail="A login and password written in the code ship to every environment "
               "and every copy of the repository.",
        fix="Store users in your database with a password hash, and load any "
            "bootstrap credential from the environment or a secret manager.",
        pattern=r"(?:admin|root|test|demo)\s*[:=]\s*['\"](?:admin|root|password|123456|test|demo|letmein)['\"]",
        cwe="CWE-798",
        owasp=OWASP_AUTH,
        hints=("admin", "root", "test", "demo"),
    ),
    _r(
        id="AUTH-PASSWORD-IN-URL",
        title="Credential in the URL",
        severity=Severity.MEDIUM,
        category="Authentication",
        detail="Query strings land in browser history, proxy logs and referrer "
               "headers, so a password there is effectively published.",
        fix="Send credentials in the request body over HTTPS, or use a token in an "
            "Authorization header.",
        pattern=r"[?&](?:password|passwd|pwd|api[_-]?key|access_token)=",
        cwe="CWE-598",
        owasp=OWASP_AUTH,
    ),
    _r(
        id="AUTH-WEAK-PASSWORD-RULE",
        title="Password length check allows very short passwords",
        severity=Severity.MEDIUM,
        category="Authentication",
        detail="A minimum under 8 characters, or a maximum that is too low, makes "
               "passwords easy to guess or forces people to reuse short ones.",
        fix="Require at least 12 characters (NIST SP 800-63B), allow up to 64 or "
            "more, and check against a breached-password list instead of "
            "complexity rules.",
        pattern=r"len\s*\(\s*(?:password|passwd|pwd)\s*\)\s*[<>]=?\s*[1-7]\b",
        cwe="CWE-521",
        owasp=OWASP_AUTH,
        hint="len",
    ),
    # ── Exposure ─────────────────────────────────────────────────────────────
    _r(
        id="LOG-SENSITIVE-VALUE",
        title="Secret written to a log",
        severity=Severity.MEDIUM,
        category="Exposure",
        detail="Logs are copied to aggregators, kept for months and read by people "
               "who should not see credentials.",
        fix="Log an identifier, not the value: log.info('login for user_id=%s', user.id).",
        pattern=r"(?:log|logger|console\.log|print|printf|println|puts)\b[^\n]{0,60}(?:password|passwd|secret|token|api[_-]?key|credit_?card)",
        cwe="CWE-532",
        owasp=OWASP_LOGGING,
        hints=("log", "print", "puts"),
    ),
    _r(
        id="EXPOSE-ENV-DUMP",
        title="Whole environment printed",
        severity=Severity.MEDIUM,
        category="Exposure",
        detail="The environment holds API keys and database passwords; dumping it "
               "to a page or a log exposes all of them.",
        fix="Print the one variable you need, and never render environment data in "
            "a response.",
        pattern=r"print\s*\(\s*os\.environ|console\.log\s*\(\s*process\.env|var_dump\s*\(\s*\$_(?:ENV|SERVER)",
        cwe="CWE-526",
        owasp=OWASP_LOGGING,
        hints=("environ", "process.env", "$_env", "$_server"),
    ),
    _r(
        id="EXPOSE-SECRET-IN-COMMENT",
        title="Credential-looking value in a comment",
        severity=Severity.MEDIUM,
        category="Exposure",
        detail="Commented-out credentials stay in the file, the history and every "
               "clone of the repository.",
        fix="Delete the line, rotate the credential, and load the new one from the "
            "environment.",
        pattern=r"(?:#|//|/\*)[^\n]{0,40}(?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*\S{6,}",
        in_comments=True,
        cwe="CWE-615",
        owasp=OWASP_LOGGING,
        hints=("password", "passwd", "api_key", "api-key", "apikey", "secret", "token"),
    ),
    # ── Supply chain ─────────────────────────────────────────────────────────
    _r(
        id="CI-UNPINNED-ACTION",
        title="GitHub Action pinned to a tag, not a commit",
        severity=Severity.HIGH,
        category="Supply chain",
        detail="A workflow that runs `uses: owner/action@v1` or `@main` executes "
               "whatever that tag points at when the job runs. Tags are mutable: if "
               "the action's repository is taken over, the attacker's code runs in "
               "your pipeline with your secrets.",
        fix="Pin the full 40-character commit SHA and let a bot bump it: "
            "uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2",
        pattern=r"uses:\s*[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+@(?!(?:[0-9a-fA-F]{40})\b)[A-Za-z0-9_.\-]+",
        languages=CONF,
        cwe="CWE-1357",
        owasp=OWASP_COMPONENTS,
        hint="uses:",
    ),
    _r(
        id="CI-CURL-PIPE",
        title="Remote script piped straight into a shell",
        severity=Severity.HIGH,
        category="Supply chain",
        detail="`curl ... | bash` runs whatever the server sends, with no check on "
               "what it is. If the host, the DNS or the file changes, so does what "
               "runs in your build.",
        fix="Download the file, verify a checksum or signature, then run it. Or use "
            "a versioned package and let the package manager verify it.",
        pattern=r"(?:curl|wget)[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b",
        languages=CONF,
        cwe="CWE-494",
        owasp=OWASP_COMPONENTS,
        hint="|",
    ),
    _r(
        id="CI-PLAINTEXT-SECRET",
        title="Credential written into a pipeline file",
        severity=Severity.CRITICAL,
        category="Supply chain",
        detail="A password or token sits in the workflow or config file itself, so "
               "it is in the repository, in the history and in every fork.",
        fix="Use the secret store: ${{ secrets.NAME }} in GitHub Actions, or the "
            "equivalent in your CI. Rotate anything already committed.",
        pattern=r"(?i)^\s*[A-Za-z0-9_.\-]{0,24}(?:password|passwd|token|api[_-]?key|secret|access[_-]?key)\s*:\s*[\"']?[A-Za-z0-9_\-]{8,}[\"']?\s*$",
        languages=CONF,
        negative=r"secrets\.|\$\{\{|vault|process\.env",
        cwe="CWE-798",
        owasp=OWASP_COMPONENTS,
        hint=":",
    ),
    _r(
        id="CI-WRITE-ALL-PERMISSIONS",
        title="Workflow token can write everything",
        severity=Severity.MEDIUM,
        category="Supply chain",
        detail="`permissions: write-all` gives every step in the job a token that "
               "can push code, edit releases and change settings, so one compromised "
               "action owns the repository.",
        fix="Grant the narrowest permissions the job needs, per job: "
            "permissions: contents: read",
        pattern=r"permissions:\s*write-all",
        languages=CONF,
        cwe="CWE-250",
        owasp=OWASP_COMPONENTS,
        hint="permissions:",
    ),
    _r(
        id="CONFIG-OLD-TLS",
        title="TLS 1.0 or 1.1 still enabled",
        severity=Severity.MEDIUM,
        category="Supply chain",
        detail="Both versions are deprecated and carry known weaknesses; every "
               "current browser and client speaks TLS 1.2 or 1.3.",
        fix="Allow only modern versions: ssl_protocols TLSv1.2 TLSv1.3 (nginx), "
            "SSLProtocol -all +TLSv1.2 +TLSv1.3 (Apache).",
        pattern=r"ssl_protocols[^;\n]*(?:TLSv1\b|TLSv1\.1)|SSLProtocol[^\n]*\+TLSv1(?:\.1)?\b",
        languages=CONF,
        cwe="CWE-326",
        owasp=OWASP_CRYPTO,
        hint="tls",
    ),
    _r(
        id="CONFIG-SAMESITE-NONE",
        title="SameSite=None cookie without Secure",
        severity=Severity.MEDIUM,
        category="Supply chain",
        detail="Browsers reject `SameSite=None` unless the cookie is also Secure, so "
               "the session silently breaks - and if a proxy adds Secure later, the "
               "cookie starts travelling cross-site.",
        fix="Send `SameSite=None; Secure` together, or use `SameSite=Lax` when the "
            "cookie does not need to cross sites.",
        pattern=r"(?i)samesite\s*=\s*none",
        negative=r"(?i)secure",
        languages=CONF + PY + PHP + JS,
        cwe="CWE-614",
        owasp=OWASP_CONFIG,
        hint="samesite",
    ),
    # ── AI / LLM code ────────────────────────────────────────────────────────
    _r(
        id="AI-PROMPT-FROM-INPUT",
        title="User input pasted straight into a model prompt",
        severity=Severity.MEDIUM,
        category="AI",
        detail="When request data is concatenated into the prompt, the caller can "
               "write instructions the model will follow - prompt injection. With "
               "tool access that becomes actions, not just words.",
        fix="Keep instructions and data apart: pass user text as a separate message "
            "with a clear role, cap its length, and never let the model's answer "
            "decide a privileged action on its own.",
        pattern=r"(?:messages|prompt|system_prompt|instructions)\s*[=:]\s*[^\n]{0,80}(?:request\.|input\s*\(|\$_GET|req\.(?:query|body))",
        languages=PY + JS + PHP,
        cwe="CWE-1427",
        owasp=OWASP_INJECTION,
        hint="prompt",
    ),
    _r(
        id="AI-OUTPUT-TO-SINK",
        title="Model output executed as code or a command",
        severity=Severity.CRITICAL,
        category="AI",
        detail="The model's answer is passed to eval, exec or a shell. Anything that "
               "can steer the model - a prompt, a document, a web page it reads - can "
               "then run code on your machine.",
        fix="Treat model output as untrusted input: parse it against a schema, "
            "allow-list the actions it may request, and never feed it to eval, exec "
            "or a shell.",
        pattern=r"\b(?:eval|exec|system|Popen|run|check_output|compile)\s*\(\s*(?:completion|response|output|result|answer|llm_?output|message|content)\b",
        languages=PY,
        cwe="CWE-94",
        owasp=OWASP_INJECTION,
        hint="(",
    ),
    _r(
        id="AI-TRUST-REMOTE-CODE",
        title="Model code downloaded and executed",
        severity=Severity.HIGH,
        category="AI",
        detail="trust_remote_code=True runs Python shipped inside a model "
               "repository. Loading a model becomes running someone else's code, "
               "and the repository can change after you reviewed it.",
        fix="Leave it off. Use a model whose code ships in a library you install "
            "and pin, or vendor the code after reading it.",
        pattern=r"trust_remote_code\s*=\s*True",
        languages=PY,
        cwe="CWE-494",
        owasp=OWASP_INTEGRITY,
        hint="trust_remote_code",
    ),
    _r(
        id="AI-TORCH-LOAD",
        title="torch.load without weights_only",
        severity=Severity.MEDIUM,
        category="AI",
        detail="torch.load unpickles the file, so a crafted checkpoint can run code "
               "when it is loaded. This is the model-file equivalent of loading a "
               "pickle from the internet.",
        fix="Pass weights_only=True (default since torch 2.6) and load only state "
            "dicts, or use safetensors.",
        pattern=r"torch\.load\s*\(",
        languages=PY,
        negative=r"weights_only\s*=\s*True",
        cwe="CWE-502",
        owasp=OWASP_INTEGRITY,
        hint="torch.load",
    ),
    _r(
        id="CI-DOCKER-LATEST",
        title="Container base image is not pinned",
        severity=Severity.MEDIUM,
        category="Supply chain",
        detail="`FROM python:latest` (or a bare tag) resolves to whatever the "
               "registry holds when the build runs, so two builds of the same "
               "commit can contain different code.",
        fix="Pin the tag to a digest: FROM python:3.12-slim@sha256:...  and bump it "
            "deliberately.",
        pattern=r"(?im)^\s*FROM\s+\S+:(?:latest)?\s*$|^\s*FROM\s+[^\s:@]+\s*$",
        languages=CONF,
        cwe="CWE-1357",
        owasp=OWASP_COMPONENTS,
        hint="from",
    ),
    _r(
        id="CI-DOCKER-ADD-URL",
        title="Container pulls a file over the network at build time",
        severity=Severity.MEDIUM,
        category="Supply chain",
        detail="ADD with a URL downloads whatever the server returns, unverified, "
               "into the image.",
        fix="Download in a RUN step, check a checksum, then COPY it in.",
        pattern=r"(?im)^\s*ADD\s+https?://",
        languages=CONF,
        cwe="CWE-494",
        owasp=OWASP_COMPONENTS,
        hint="add http",
    ),
    _r(
        id="CI-INSECURE-INDEX",
        title="Package install trusts an unverified source",
        severity=Severity.HIGH,
        category="Supply chain",
        detail="--trusted-host turns off TLS checking, and an http:// index sends "
               "packages over the network where they can be swapped. Either way, "
               "the install is not authenticated.",
        fix="Use https for the index, keep certificate checks on, and pin hashes "
            "with a lock file.",
        pattern=r"--trusted-host|--index-url[=\s]+http://|--extra-index-url[=\s]+http://",
        languages=CONF,
        cwe="CWE-494",
        owasp=OWASP_COMPONENTS,
        hints=("trusted-host", "index-url", "index_url"),
    ),
    # ── Infrastructure ───────────────────────────────────────────────────────
    _r(
        id="IAC-PRIVILEGED-CONTAINER",
        title="Container runs privileged",
        severity=Severity.CRITICAL,
        category="Infrastructure",
        detail="privileged: true gives the container every capability and access to "
               "the host's devices. A process that breaks out of the app is then root "
               "on the node.",
        fix="Drop it. Add only the capabilities the workload needs: "
            "securityContext: {capabilities: {add: [\"NET_BIND_SERVICE\"]}}",
        pattern=r"(?i)^\s*privileged\s*:\s*true",
        languages=CONF,
        cwe="CWE-250",
        owasp=OWASP_CONFIG,
        hint="privileged",
    ),
    _r(
        id="IAC-HOSTPATH-MOUNT",
        title="Host filesystem mounted into a container",
        severity=Severity.HIGH,
        category="Infrastructure",
        detail="hostPath mounts a directory from the node. Writing there, or mounting "
               "/var/run/docker.sock or /, turns a container escape into host control.",
        fix="Use a PersistentVolume, or mount a single read-only file. Never mount "
            "docker.sock or /.",
        pattern=r"(?i)^\s*(?:-\s*)?hostPath\s*:",
        languages=CONF,
        cwe="CWE-250",
        owasp=OWASP_CONFIG,
        hint="hostpath",
    ),
    _r(
        id="IAC-CONTAINER-RUNS-AS-ROOT",
        title="Container runs as root",
        severity=Severity.MEDIUM,
        category="Infrastructure",
        detail="Without runAsNonRoot the container starts as uid 0, so any file write "
               "or capability bug lands with full rights inside the image.",
        fix="Set securityContext: {runAsNonRoot: true, runAsUser: 10001} and a "
            "matching USER in the Dockerfile.",
        pattern=r"(?i)^\s*(?:runAsUser\s*:\s*0|runAsNonRoot\s*:\s*false|user\s*:\s*[\"']?root[\"']?\s*$)",
        languages=CONF,
        cwe="CWE-250",
        owasp=OWASP_CONFIG,
        hints=("runasuser", "runasnonroot", "user:"),
    ),
    _r(
        id="IAC-OPEN-INGRESS",
        title="Firewall rule open to the whole internet",
        severity=Severity.HIGH,
        category="Infrastructure",
        detail="A CIDR of 0.0.0.0/0 (or ::/0) on an ingress rule publishes the port to "
               "every address. Databases and admin ports found this way are scanned "
               "within hours.",
        fix="Restrict the CIDR to the networks that need it, and put a load balancer "
            "in front of anything public.",
        pattern=r"(?i)(?:cidr_blocks|ipv6_cidr_blocks|source_ranges|cidr)\s*=?\s*\[?[^\]\n]*0\.0\.0\.0/0|::/0",
        languages=CONF,
        cwe="CWE-284",
        owasp=OWASP_CONFIG,
        hint="0.0.0.0/0",
    ),
    _r(
        id="IAC-PUBLIC-STORAGE",
        title="Storage bucket made public",
        severity=Severity.CRITICAL,
        category="Infrastructure",
        detail="A public ACL or public bucket policy exposes every object to anyone "
               "with the URL, and search engines index them.",
        fix="Keep the bucket private and serve files through signed URLs or a CDN "
            "with its own access control.",
        pattern=r"(?i)acl\s*=\s*[\"']public-(?:read|read-write)[\"']|publicly_accessible\s*=\s*true|block_public_acls\s*=\s*false",
        languages=CONF,
        cwe="CWE-284",
        owasp=OWASP_CONFIG,
        hints=("public-read", "publicly_accessible", "block_public_acls"),
    ),
)

RULES_BY_ID = dict((rule.id, rule) for rule in RULES)  # type: Dict[str, Rule]

SECRET_CATEGORY = "Secrets"

CATEGORIES = tuple(
    sorted(set(rule.category for rule in RULES) | {SECRET_CATEGORY})
)

SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)

# Supplemental rule guidance for specialized scanners (SQLi, Secrets, Dependencies, Web)
EXTRA_EXPLANATIONS = {
    "SQLI-STRING-BUILD": {
        "title": "SQL query built by string interpolation or concatenation",
        "severity": Severity.HIGH,
        "category": "Injection",
        "cwe": "CWE-89",
        "owasp": OWASP_INJECTION,
        "detail": "A SQL statement is constructed by formatting or concatenating values directly into the query string. User-supplied quotes or keywords can alter the query logic.",
        "fix": "Use parameterised queries (prepared statements) with ? / %s / $1 placeholders and pass values separately. Use an explicit allow-list for dynamic table or column names.",
    },
    "SQLI-RAW-STATEMENT": {
        "title": "Raw JDBC Statement object used",
        "severity": Severity.MEDIUM,
        "category": "Injection",
        "cwe": "CWE-89",
        "owasp": OWASP_INJECTION,
        "detail": "java.sql.Statement executes raw SQL strings without parameter binding.",
        "fix": "Switch to Connection.prepareStatement(...) with ? placeholders and typed setters (setString, setInt).",
    },
    "SQLI-LEGACY-MYSQL": {
        "title": "Removed PHP mysql_* API used",
        "severity": Severity.HIGH,
        "category": "Injection",
        "cwe": "CWE-89",
        "owasp": OWASP_INJECTION,
        "detail": "mysql_query() was removed in PHP 7 and lacks native parameterised queries.",
        "fix": "Migrate to PDO or mysqli with prepare() and bound parameters.",
    },
    "SQLI-DJANGO-RAW": {
        "title": "Django raw() / extra() query bypasses ORM escaping",
        "severity": Severity.MEDIUM,
        "category": "Injection",
        "cwe": "CWE-89",
        "owasp": OWASP_INJECTION,
        "detail": "Using raw() or extra() exposes raw SQL formatting risks if inputs are interpolated.",
        "fix": "Prefer standard ORM methods, or pass parameters as a separate list: Model.objects.raw('... WHERE id = %s', [pk]).",
    },
    "SQLI-RAW-QUERY": {
        "title": "Raw SQL helper used in Node.js",
        "severity": Severity.MEDIUM,
        "category": "Injection",
        "cwe": "CWE-89",
        "owasp": OWASP_INJECTION,
        "detail": "sequelize.raw / knex.raw / pg.raw executes raw query strings.",
        "fix": "Pass bind parameters separately instead of interpolating variables.",
    },
    "SECRET-HARDCODED": {
        "title": "Hardcoded high-entropy secret in source",
        "severity": Severity.HIGH,
        "category": "Secrets",
        "cwe": "CWE-798",
        "owasp": OWASP_AUTH,
        "detail": "A credential-like variable is assigned a high-entropy literal directly in source code.",
        "fix": "Load secrets from environment variables or a secret manager and rotate any pushed values.",
    },
    "SECRET-FILE-IN-PROJECT": {
        "title": "Credential-bearing file committed in project tree",
        "severity": Severity.HIGH,
        "category": "Secrets",
        "cwe": "CWE-538",
        "owasp": OWASP_AUTH,
        "detail": "Files such as .env, id_rsa, credentials.json, or wp-config.php normally store private keys or database passwords.",
        "fix": "Remove sensitive files from git tracking, add them to .gitignore, and rotate exposed credentials.",
    },
    "DEP-KNOWN-VULNERABLE": {
        "title": "Dependency version has a known vulnerability",
        "severity": Severity.HIGH,
        "category": "Dependencies",
        "cwe": "CWE-1104",
        "owasp": OWASP_COMPONENTS,
        "detail": "The pinned version of a dependency is older than a patched release addressing a published CVE.",
        "fix": "Upgrade the package to the fixed version or newer and regenerate lock files.",
    },
    "DEP-UNPINNED": {
        "title": "Dependency version is unpinned or uses a wide range",
        "severity": Severity.LOW,
        "category": "Dependencies",
        "cwe": "CWE-1104",
        "owasp": OWASP_COMPONENTS,
        "detail": "Unpinned dependencies (^, ~, >=, *) can pull unreviewed or compromised releases during fresh builds.",
        "fix": "Pin exact dependency versions in production manifests and commit a lock file.",
    },
    "DEP-OUTDATED": {
        "title": "Dependency is behind latest upstream release",
        "severity": Severity.INFO,
        "category": "Dependencies",
        "cwe": "CWE-1104",
        "owasp": OWASP_COMPONENTS,
        "detail": "Running significantly behind upstream releases delays security fixes and widens future upgrade effort.",
        "fix": "Review the changelog and update regularly.",
    },
    "NO-HTTPS": {
        "title": "Site served over unencrypted HTTP",
        "severity": Severity.HIGH,
        "category": "Cryptography",
        "cwe": "CWE-319",
        "owasp": OWASP_CRYPTO,
        "detail": "Traffic over plain HTTP can be intercepted or modified in transit.",
        "fix": "Redirect all http:// requests to https:// (301) and enable Strict-Transport-Security.",
    },
    "HSTS-MISSING": {
        "title": "Missing Strict-Transport-Security header",
        "severity": Severity.MEDIUM,
        "category": "Configuration",
        "cwe": "CWE-319",
        "owasp": OWASP_CONFIG,
        "detail": "Without HSTS, initial plain HTTP connections remain vulnerable to SSL-stripping downgrades.",
        "fix": "Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.",
    },
    "TLS-INVALID-CERTIFICATE": {
        "title": "TLS certificate failed chain/hostname verification",
        "severity": Severity.HIGH,
        "category": "Cryptography",
        "cwe": "CWE-295",
        "owasp": OWASP_CRYPTO,
        "detail": "Clients cannot verify the server identity against a trusted certificate authority.",
        "fix": "Install a valid CA-signed certificate matching the domain name with the full intermediate chain.",
    },
    "TLS-EXPIRED": {
        "title": "TLS certificate has expired",
        "severity": Severity.CRITICAL,
        "category": "Cryptography",
        "cwe": "CWE-298",
        "owasp": OWASP_CRYPTO,
        "detail": "An expired certificate causes browser security warnings and breaks automated clients.",
        "fix": "Renew the certificate immediately and automate renewals.",
    },
    "TLS-EXPIRING": {
        "title": "TLS certificate expires within 21 days",
        "severity": Severity.MEDIUM,
        "category": "Cryptography",
        "cwe": "CWE-298",
        "owasp": OWASP_CRYPTO,
        "detail": "The certificate is nearing expiration, risking an unexpected outage.",
        "fix": "Renew the certificate and configure automated renewal monitoring.",
    },
    "CSP-MISSING": {
        "title": "Missing Content-Security-Policy header",
        "severity": Severity.MEDIUM,
        "category": "Configuration",
        "cwe": "CWE-693",
        "owasp": OWASP_CONFIG,
        "detail": "Without a CSP, browsers allow inline scripts and arbitrary external resource loads if XSS occurs.",
        "fix": "Add a restrictive Content-Security-Policy starting with default-src 'self'; object-src 'none'; frame-ancestors 'none'.",
    },
    "COOKIE-NO-HTTPONLY": {
        "title": "Session cookie readable by JavaScript",
        "severity": Severity.MEDIUM,
        "category": "Configuration",
        "cwe": "CWE-1004",
        "owasp": OWASP_CONFIG,
        "detail": "Cookies missing HttpOnly can be accessed via document.cookie if an XSS vulnerability exists.",
        "fix": "Set the HttpOnly attribute on session and authentication cookies.",
    },
    "ERROR-DISCLOSURE": {
        "title": "Detailed server/database error exposed in response",
        "severity": Severity.HIGH,
        "category": "Configuration",
        "cwe": "CWE-209",
        "owasp": OWASP_CONFIG,
        "detail": "Stack traces or database error strings leak internal technology, queries, and file paths.",
        "fix": "Disable debug mode in production and render generic error responses while logging details server-side.",
    },
}


def sqli_rule_views():
    # type: () -> list
    """The SQL injection rules, as catalogue entries."""
    from defense import scanner

    views = [
        Rule(
            id="SQLI-STRING-BUILD",
            title="SQL query built by string interpolation",
            severity=Severity.HIGH,
            category="Injection",
            detail="A SQL statement is assembled from pieces with an f-string, % "
                   "formatting, .format(), + or a template literal. A quote in the "
                   "value changes the statement. Reported as CRITICAL when the value "
                   "comes straight from the request or argv.",
            fix="Send the values separately with placeholders: "
                "cursor.execute('SELECT * FROM users WHERE email = %s', (email,)). "
                "Pick table and column names from a hard-coded allow-list.",
            pattern="(SQL statement + dynamic construction)",
            cwe="CWE-89",
            owasp=OWASP_INJECTION,
            tags=("sql", "injection"),
        )
    ]
    for rule_id, language, pattern, severity, detail, fix in scanner.API_RULES:
        views.append(
            Rule(
                id=rule_id,
                title="Raw SQL API used in %s code" % language,
                severity=severity,
                category="Injection",
                detail=detail,
                fix=fix,
                pattern=pattern,
                languages=(language,),
                cwe="CWE-89",
                owasp=OWASP_INJECTION,
                tags=("sql", "injection"),
            )
        )
    return views


def secret_rule_views():
    # type: () -> list
    """The secret patterns, with the severity the audit reports."""
    from defense import secrets as secret_scanner

    views = []
    for rule_id, title, severity, pattern, cwe, fix in secret_scanner.PATTERNS:
        if not title.lower().endswith("in the source"):
            title = title + " in the source"
        views.append(
            Rule(
                id=rule_id,
                title=title,
                severity=severity,
                category=SECRET_CATEGORY,
                detail="A value with the shape of a live credential is written in "
                       "the file. Anyone with the repository, a backup or a fork "
                       "has it too.",
                fix=fix,
                pattern=pattern,
                cwe=cwe,
                owasp=OWASP_AUTH,
                tags=("secrets",),
            )
        )
    views.append(
        Rule(
            id="SECRET-HARDCODED",
            title="Hardcoded secret in the source",
            severity=Severity.HIGH,
            category=SECRET_CATEGORY,
            detail="A name such as password, token or api_key is assigned a "
                   "literal value with high entropy, so it ships with every copy "
                   "of the project.",
            fix="Load it from the environment or a secret manager, and rotate it "
                "if it was ever pushed.",
            pattern="(name = \"value\", value entropy >= 3.2, length >= 10)",
            cwe="CWE-798",
            owasp=OWASP_AUTH,
            tags=("secrets",),
        )
    )
    views.append(
        Rule(
            id="SECRET-FILE-IN-PROJECT",
            title="Credential-bearing file inside the project",
            severity=Severity.HIGH,
            category=SECRET_CATEGORY,
            detail="A file whose name normally holds credentials (.env, id_rsa, "
                   ".npmrc, wp-config.php ...) is part of the tree. Severity "
                   "follows the file: CRITICAL for a private key, HIGH for .env.",
            fix="Add it to .gitignore, move the values into environment variables "
                "or a secret manager, and rotate anything already pushed.",
            pattern="(file name matches the sensitive-file list)",
            cwe="CWE-538",
            owasp=OWASP_AUTH,
            tags=("secrets",),
        )
    )
    return views


_CATALOGUE = None  # type: object


def catalogue():
    # type: () -> list
    """Every rule the audit can report: the code rules plus the secret scanner."""
    global _CATALOGUE
    if _CATALOGUE is None:
        _CATALOGUE = list(RULES) + sqli_rule_views() + secret_rule_views()
    return list(_CATALOGUE)


def explain_rule(rule_id):
    # type: (str) -> object
    """Return a Rule (or Rule-compatible object) for any catalogue or scanner rule ID."""
    key = (rule_id or "").strip().upper()
    if key in RULES_BY_ID:
        return RULES_BY_ID[key]
    for rule in catalogue():
        if rule.id == key:
            return rule
    if key in EXTRA_EXPLANATIONS:
        info = EXTRA_EXPLANATIONS[key]
        return Rule(
            id=key,
            title=info["title"],
            severity=info["severity"],
            category=info["category"],
            detail=info["detail"],
            fix=info["fix"],
            pattern="(specialized scanner rule)",
            cwe=info.get("cwe", ""),
            owasp=info.get("owasp", ""),
        )
    if key.startswith("SECRET-"):
        return Rule(
            id=key,
            title="Hardcoded credential pattern detected (%s)" % key,
            severity=Severity.HIGH,
            category="Secrets",
            detail="A known token or private-key format was detected in source code.",
            fix="Revoke/rotate the credential, remove it from git history if committed, and load from an environment variable or secret manager.",
            pattern="(secret scanner pattern)",
            cwe="CWE-798",
            owasp=OWASP_AUTH,
        )
    return None


def rules_for(language, categories=None):
    # type: (str, object) -> list
    """Rules that apply to ``language`` (and to the chosen categories)."""
    wanted = (
        set(str(c).strip().lower() for c in categories if str(c).strip())
        if categories
        else None
    )
    chosen = []
    for rule in RULES:
        if wanted and rule.category.lower() not in wanted:
            continue
        if language == "text":
            if "text" not in rule.languages:
                continue
        elif rule.languages and language not in rule.languages:
            continue
        chosen.append(rule)
    return chosen
