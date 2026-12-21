import re

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

SECRET_NAME = re.compile(r"(password|passwd|pwd|secret|token|api_?key|private_?key)", re.IGNORECASE)

RANDOM_FUNCS = {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "uniform", "shuffle"}

DESERIALIZERS = {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "dill.loads", "dill.load", "cPickle.loads"}

WEAK_HASHES = {"hashlib.md5", "hashlib.sha1"}

RULES = {
    "PY001": {
        "title": "Use of eval/exec on dynamic input",
        "severity": "HIGH",
        "cwe": "CWE-95",
        "owasp": "A03:2021 Injection",
        "recommendation": "Never evaluate user input. Use ast.literal_eval or a whitelist based expression parser.",
    },
    "PY002": {
        "title": "Insecure deserialization",
        "severity": "HIGH",
        "cwe": "CWE-502",
        "owasp": "A08:2021 Software and Data Integrity Failures",
        "recommendation": "Use a data-only format such as JSON and validate the structure after parsing.",
    },
    "PY003": {
        "title": "OS command injection risk",
        "severity": "HIGH",
        "cwe": "CWE-78",
        "owasp": "A03:2021 Injection",
        "recommendation": "Pass arguments as a list with shell=False and validate input against a strict pattern.",
    },
    "PY004": {
        "title": "Weak hash algorithm",
        "severity": "MEDIUM",
        "cwe": "CWE-328",
        "owasp": "A02:2021 Cryptographic Failures",
        "recommendation": "Hash passwords with PBKDF2, bcrypt or Argon2 and a unique salt. Use SHA-256 or stronger for integrity checks.",
    },
    "PY005": {
        "title": "SQL injection via string built query",
        "severity": "HIGH",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "recommendation": "Use parameterized queries with placeholders and pass values separately.",
    },
    "PY006": {
        "title": "Hardcoded credential or secret",
        "severity": "HIGH",
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "recommendation": "Load secrets from environment variables or a secret manager and rotate any exposed value.",
    },
    "PY007": {
        "title": "Non-cryptographic random generator",
        "severity": "MEDIUM",
        "cwe": "CWE-338",
        "owasp": "A02:2021 Cryptographic Failures",
        "recommendation": "Use the secrets module for tokens, passwords and any security sensitive value.",
    },
    "PY008": {
        "title": "Insecure temporary file creation",
        "severity": "MEDIUM",
        "cwe": "CWE-377",
        "owasp": "A05:2021 Security Misconfiguration",
        "recommendation": "Use tempfile.NamedTemporaryFile or tempfile.mkstemp which create files atomically.",
    },
    "PY009": {
        "title": "TLS certificate verification disabled",
        "severity": "HIGH",
        "cwe": "CWE-295",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "recommendation": "Use ssl.create_default_context() and keep certificate and hostname verification enabled.",
    },
    "PY010": {
        "title": "Bare or silent exception handler",
        "severity": "LOW",
        "cwe": "CWE-703",
        "owasp": "A09:2021 Security Logging and Monitoring Failures",
        "recommendation": "Catch specific exceptions, handle them explicitly and log security relevant failures.",
    },
    "PY011": {
        "title": "Assert used in application logic",
        "severity": "LOW",
        "cwe": "CWE-617",
        "owasp": "A04:2021 Insecure Design",
        "recommendation": "Asserts are removed with python -O. Use explicit checks that raise exceptions for validation and authorization.",
    },
    "PY012": {
        "title": "Possible path traversal in file access",
        "severity": "MEDIUM",
        "cwe": "CWE-22",
        "owasp": "A01:2021 Broken Access Control",
        "recommendation": "Resolve the final path and confirm it stays inside the allowed base directory before opening it.",
    },
    "PY013": {
        "title": "Unsafe YAML loading",
        "severity": "HIGH",
        "cwe": "CWE-502",
        "owasp": "A08:2021 Software and Data Integrity Failures",
        "recommendation": "Use yaml.safe_load instead of yaml.load.",
    },
    "PY014": {
        "title": "Debug mode enabled",
        "severity": "MEDIUM",
        "cwe": "CWE-489",
        "owasp": "A05:2021 Security Misconfiguration",
        "recommendation": "Disable debug mode in any deployed environment.",
    },
}
