"""Finds credentials committed to a project."""

import math
import re
from typing import List, Optional

from defense.models import Finding, Severity
from defense.textutil import EVIDENCE_CHARS, snippet

PLACEHOLDER = re.compile(
    r"(?:example|sample|dummy|placeholder|your[_-]|changeme|change[_-]?me|xxx+"
    r"|redacted|fake|test[_-]?key|<[^>]{0,40}>|\{\{|\$\{|%\(|\.\.\.|^\s*$"
    r"|(?:env|os\.environ|process\.env|getenv|System\.getenv))",
    re.IGNORECASE,
)

# (rule id, title, severity, pattern, cwe, fix)
PATTERNS = (
    (
        "SECRET-AWS-KEY", "AWS access key id", Severity.CRITICAL,
        r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA)[0-9A-Z]{16}\b", "CWE-798",
        "Revoke the key in IAM now, issue a new one, and load it from the "
        "environment or an instance role. Check the account's billing for use.",
    ),
    (
        "SECRET-AWS-SECRET", "AWS secret access key", Severity.CRITICAL,
        r"(?i)aws[_\- ]{0,2}secret[_\- ]{0,2}access[_\- ]{0,2}key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}",
        "CWE-798",
        "Rotate the key pair in IAM and keep the secret in a secret manager, never "
        "in a file that git can see.",
    ),
    (
        "SECRET-GOOGLE-API", "Google API key", Severity.HIGH,
        r"\bAIza[0-9A-Za-z\-_]{35}\b", "CWE-798",
        "Restrict the key in Google Cloud Console (HTTP referrer, IP, or API), "
        "rotate it, and keep it out of source.",
    ),
    (
        "SECRET-GITHUB-TOKEN", "GitHub token", Severity.CRITICAL,
        r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", "CWE-798",
        "Revoke the token at github.com/settings/tokens, then use a GitHub App or "
        "an Actions secret instead of a literal.",
    ),
    (
        "SECRET-GITHUB-FINE-GRAINED", "GitHub fine-grained token", Severity.CRITICAL,
        r"\bgithub_pat_[A-Za-z0-9_]{22,}\b", "CWE-798",
        "Revoke the token at github.com/settings/personal-access-tokens; a "
        "fine-grained token can be scoped to specific repositories.",
    ),
    (
        "SECRET-PYPI-TOKEN", "PyPI upload token", Severity.HIGH,
        r"\bpypi-[A-Za-z0-9_\-]{16,}\b", "CWE-798",
        "Revoke the token at pypi.org/manage/account/token/ and use a scoped, "
        "short-lived one from the CI environment.",
    ),
    (
        "SECRET-DIGITALOCEAN", "DigitalOcean API token", Severity.HIGH,
        r"\bdop_v1_[a-f0-9]{64}\b", "CWE-798",
        "Revoke the token in the DigitalOcean API settings and load the new one "
        "from the environment.",
    ),
    (
        "SECRET-GITLAB-TOKEN", "GitLab token", Severity.HIGH,
        r"\bglpat-[A-Za-z0-9\-_]{20,}", "CWE-798",
        "Revoke it in GitLab settings and use a masked CI/CD variable.",
    ),
    (
        "SECRET-SLACK-TOKEN", "Slack token", Severity.HIGH,
        r"\bxox[baprs]-[A-Za-z0-9\-]{10,}", "CWE-798",
        "Revoke the token in your Slack app settings and store the new one as an "
        "environment variable.",
    ),
    (
        "SECRET-SLACK-WEBHOOK", "Slack incoming webhook", Severity.MEDIUM,
        r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}", "CWE-798",
        "Regenerate the webhook in Slack and load the URL from configuration.",
    ),
    (
        "SECRET-STRIPE-LIVE", "Stripe live secret key", Severity.CRITICAL,
        r"\bsk_live_[0-9a-zA-Z]{20,}", "CWE-798",
        "Roll the key in the Stripe dashboard immediately - a live key can move "
        "money - then load it from the environment.",
    ),
    (
        "SECRET-SENDGRID", "SendGrid API key", Severity.HIGH,
        r"\bSG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}", "CWE-798",
        "Delete the key in SendGrid and create a restricted one stored as an "
        "environment variable.",
    ),
    (
        "SECRET-TWILIO", "Twilio API key", Severity.HIGH,
        r"\bSK[0-9a-f]{32}\b", "CWE-798",
        "Revoke the key in the Twilio console and keep the new one in a secret "
        "manager.",
    ),
    (
        "SECRET-PRIVATE-KEY", "Private key block", Severity.CRITICAL,
        r"-----BEGIN (?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED) PRIVATE KEY-----", "CWE-321",
        "Treat the key as compromised: remove it from the repository, generate a "
        "new pair, and replace the public key wherever it is trusted. History "
        "keeps a copy, so rewrite history and force-rotate.",
    ),
    (
        "SECRET-JWT", "JSON Web Token in the source", Severity.MEDIUM,
        r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "CWE-798",
        "Tokens in source are usually captured session tokens. Remove it and take "
        "tokens from the request at runtime.",
    ),
    (
        "SECRET-CONNECTION-STRING", "Database URL with a password", Severity.CRITICAL,
        r"\b(?:mysql|postgres|postgresql|mongodb(?:\+srv)?|redis|amqp|amqps|mssql)://[^\s:@/'\"]+:[^\s:@/'\"]{3,}@",
        "CWE-798",
        "Move the URL to an environment variable (DATABASE_URL), change the "
        "database password, and restrict which hosts may connect.",
    ),
    (
        "SECRET-NPM-TOKEN", "npm auth token", Severity.HIGH,
        r"_authToken\s*=\s*[A-Za-z0-9\-_]{20,}", "CWE-798",
        "Revoke the token on npmjs.com and use NODE_AUTH_TOKEN from the CI "
        "environment.",
    ),
    (
        "SECRET-OPENAI", "OpenAI API key", Severity.CRITICAL,
        r"\bsk-(?!(?:live_|test_|ant-))(?:proj-)?[A-Za-z0-9_\-]{20,}\b", "CWE-798",
        "Revoke the key at platform.openai.com/api-keys, then load the new one from "
        "the environment. Check the usage page for spend you did not make.",
    ),
    (
        "SECRET-ANTHROPIC", "Anthropic API key", Severity.CRITICAL,
        r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b", "CWE-798",
        "Revoke the key in the Anthropic console and load the new one from the "
        "environment.",
    ),
    (
        "SECRET-HUGGINGFACE", "Hugging Face token", Severity.HIGH,
        r"\bhf_[A-Za-z0-9]{30,}\b", "CWE-798",
        "Revoke the token at huggingface.co/settings/tokens; a write token can "
        "replace model weights that others download.",
    ),
    (
        "SECRET-SUPABASE", "Supabase service key", Severity.CRITICAL,
        r"\bsbp_[a-f0-9]{40}\b", "CWE-798",
        "Rotate the service role key in the Supabase dashboard. It bypasses row "
        "level security, so treat it like a database password.",
    ),
    (
        "SECRET-TELEGRAM", "Telegram bot token", Severity.HIGH,
        r"\b\d{8,10}:[A-Za-z0-9_\-]{30,40}\b", "CWE-798",
        "Revoke the token with BotFather (/revoke) and load the new one from the "
        "environment.",
    ),
    (
        "SECRET-DISCORD", "Discord bot token", Severity.HIGH,
        r"\b[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27}\b", "CWE-798",
        "Reset the bot token in the Discord developer portal.",
    ),
    (
        "SECRET-GCP-SERVICE-ACCOUNT", "Google service account key file", Severity.CRITICAL,
        r'"type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key"', "CWE-798",
        "Delete the key in Google Cloud IAM, create a new one, and use workload "
        "identity instead of a key file where you can.",
    ),
    (
        "SECRET-AZURE-STORAGE", "Azure storage account key", Severity.CRITICAL,
        r"AccountKey=[A-Za-z0-9+/=]{40,}", "CWE-798",
        "Rotate the key in the Azure portal and switch to a managed identity or "
        "SAS token.",
    ),
)

GENERIC_ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key"
    r"|private[_\-]?key|auth[_\-]?token|client[_\-]?secret|encryption[_\-]?key)"
    r"\b\s*[:=]\s*['\"]([^'\"\s]{10,})['\"]"
)

SENSITIVE_FILE_SEVERITY = {
    ".env": Severity.HIGH,
    ".env.local": Severity.HIGH,
    ".env.production": Severity.HIGH,
    ".env.development": Severity.MEDIUM,
    ".env.backup": Severity.HIGH,
    "id_rsa": Severity.CRITICAL,
    "id_dsa": Severity.CRITICAL,
    "id_ecdsa": Severity.CRITICAL,
    "id_ed25519": Severity.CRITICAL,
    "credentials": Severity.HIGH,
    "credentials.json": Severity.HIGH,
    ".pgpass": Severity.HIGH,
    ".htpasswd": Severity.HIGH,
    ".netrc": Severity.HIGH,
    ".npmrc": Severity.MEDIUM,
    ".pypirc": Severity.MEDIUM,
    ".s3cfg": Severity.HIGH,
    "secrets.yml": Severity.HIGH,
    "secrets.yaml": Severity.HIGH,
    "wp-config.php": Severity.HIGH,
    "local_settings.py": Severity.MEDIUM,
}


def shannon_entropy(value):
    # type: (str) -> float
    """Bits per character: how 'random' a string looks."""
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = float(len(value))
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log(probability, 2)
    return entropy


def _looks_like_placeholder(value):
    # type: (str) -> bool
    if PLACEHOLDER.search(value):
        return True
    # A long run of one character, or a value with no digits and no symbols, is
    # more likely a word than a key.
    if len(set(value)) <= 3:
        return True
    if re.match(r"^[a-z]{10,}$", value) and shannon_entropy(value) < 3.0:
        return True
    return False


def scan_text(text, path, min_severity=None):
    # type: (str, str, Optional[str]) -> List[Finding]
    """Look for credentials in one file's contents."""
    findings = []
    seen = set()

    for index, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()[:4000]
        if len(line) < 8:
            continue

        for rule, title, severity, pattern, cwe, fix in PATTERNS:
            match = re.search(pattern, line)
            if not match:
                continue
            if _looks_like_placeholder(match.group(0)):
                continue
            key = (index, rule)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule=rule,
                    title=title + " in the source",
                    severity=severity,
                    detail="A value that looks like a live credential is written in "
                           "this file. Anyone with the repository, a backup or a "
                           "fork has it too.",
                    fix=fix,
                    file=path,
                    line=index,
                    evidence=_mask(snippet(raw)),
                    cwe=cwe,
                    extra={"category": "Secrets", "owasp": "A07:2021 Identification and Authentication Failures"},
                )
            )

        match = GENERIC_ASSIGNMENT.search(line)
        if match:
            value = match.group(1)
            if (
                not _looks_like_placeholder(value)
                and shannon_entropy(value) >= 3.2
                and (index, "SECRET-HARDCODED") not in seen
            ):
                seen.add((index, "SECRET-HARDCODED"))
                findings.append(
                    Finding(
                        rule="SECRET-HARDCODED",
                        title="Hardcoded secret in the source",
                        severity=Severity.HIGH,
                        detail="A secret-looking value is assigned directly in the "
                               "code, so it ships with every copy of the project and "
                               "cannot be rotated without a release.",
                        fix="Load it from the environment or a secret manager: "
                            "os.environ['API_KEY']. If this value was ever pushed, "
                            "rotate it.",
                        file=path,
                        line=index,
                        evidence=_mask(snippet(raw)),
                        cwe="CWE-798",
                        extra={"category": "Secrets", "owasp": "A07:2021 Identification and Authentication Failures"},
                    )
                )

    if min_severity:
        findings = [f for f in findings if Severity.at_least(f.severity, min_severity)]
    return findings


def _mask(line):
    # type: (str) -> str
    """Keep the shape of the line but hide the middle of long values."""
    def hide(match):
        value = match.group(0)
        if len(value) <= 12:
            return value
        return value[:6] + "..." + value[-4:]

    return re.sub(r"[A-Za-z0-9_\-+/=]{13,}", hide, line)[:EVIDENCE_CHARS]


def sensitive_file_finding(path, display_path):
    # type: (str, str) -> Optional[Finding]
    """Flag a credential-bearing file that is part of the project tree."""
    import os

    name = os.path.basename(path).lower()
    if name not in SENSITIVE_FILE_SEVERITY:
        return None
    try:
        if os.path.getsize(path) == 0:
            return None
    except OSError:
        return None
    return Finding(
        rule="SECRET-FILE-IN-PROJECT",
        title="Credential-bearing file inside the project",
        severity=SENSITIVE_FILE_SEVERITY[name],
        detail="'%s' normally holds credentials or keys. If it is committed, every "
               "clone and fork carries them." % os.path.basename(path),
        fix="Add it to .gitignore, move the values into environment variables or a "
            "secret manager, and rotate anything that was already pushed. For a "
            "committed file, remove it from history as well as the working tree.",
        file=display_path,
        evidence=os.path.basename(path),
        cwe="CWE-538",
        extra={"category": "Secrets", "owasp": "A07:2021 Identification and Authentication Failures"},
    )
