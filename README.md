# Secure Coding Review

A small, fully executable project that demonstrates a complete secure code review workflow in Python.

It contains:

1. A deliberately vulnerable sample application (`target_app/vulnerable_app.py`).
2. A custom static analyzer built on Python's `ast` module (`scanner/`).
3. A fixed version of the same application (`target_app/secure_app.py`).
4. Automated tests that prove each vulnerability is exploitable in the original and blocked in the fixed version (`tests/`).
5. Generated reports in JSON, Markdown and HTML (`reports/`).
6. A written findings document with remediation steps and best practices (`docs/SECURITY_REVIEW_REPORT.md`).

> The vulnerable application is intentionally insecure and exists only for learning. Never deploy it.

## Task Coverage

| Task requirement | Where it is covered |
|---|---|
| Select a language and application to audit | Python, `target_app/vulnerable_app.py` (user store, calculator, file reader, diagnostics, profile loader) |
| Identify vulnerabilities through code review | Manual review documented in `docs/SECURITY_REVIEW_REPORT.md` |
| Use static analyzers or manual inspection | Custom analyzer in `scanner/`, optional Bandit integration |
| Recommendations and best practices | Remediation per finding plus checklist in the report, implemented in `secure_app.py` |
| Document findings and remediation | `reports/` (generated) and `docs/SECURITY_REVIEW_REPORT.md` |

## Requirements

- Python 3.9 or newer
- No third party packages are needed. Bandit is optional.

## Quick Start

```bash
git clone <your-repository-url>
cd secure-code-review
python main.py demo
```

On some systems use `python3` instead of `python`.

`demo` performs two steps:

1. Scans the vulnerable and the secure application and prints the findings.
2. Runs the test suite that exploits the vulnerable code and verifies the fixes.

Reports are saved in the `reports/` folder.

## Usage

Scan any Python file or folder:

```bash
python main.py scan target_app/vulnerable_app.py
python main.py scan path/to/your/project --out my_reports --name my_project
```

Fail with exit code 1 when findings at or above a severity exist (useful for CI):

```bash
python main.py scan target_app/secure_app.py --fail-on LOW
```

Add an independent scan with Bandit:

```bash
pip install -r requirements.txt
python main.py scan target_app/vulnerable_app.py --bandit
```

Run only the tests:

```bash
python -m unittest discover -s tests -t . -v
```

## Project Structure

```
secure-code-review/
├── main.py
├── requirements.txt
├── scanner/
│   ├── analyzer.py
│   ├── report.py
│   └── rules.py
├── target_app/
│   ├── vulnerable_app.py
│   ├── secure_app.py
│   ├── secret_config.txt
│   └── data/welcome.txt
├── tests/
│   ├── test_exploits.py
│   └── test_scanner.py
├── docs/SECURITY_REVIEW_REPORT.md
├── reports/
└── .github/workflows/ci.yml
```

## Vulnerabilities Covered

| ID | Vulnerability | CWE | OWASP Top 10 (2021) | Fix applied |
|---|---|---|---|---|
| PY001 | eval on user input | CWE-95 | A03 Injection | Whitelist based AST evaluator |
| PY002 | Insecure deserialization (pickle) | CWE-502 | A08 Integrity Failures | JSON with validation |
| PY003 | OS command injection | CWE-78 | A03 Injection | Argument list, no shell, input validation |
| PY004 | Weak hash (unsalted MD5) | CWE-328 | A02 Cryptographic Failures | PBKDF2-HMAC-SHA256 with random salt |
| PY005 | SQL injection | CWE-89 | A03 Injection | Parameterized queries |
| PY006 | Hardcoded secrets | CWE-798 | A07 Auth Failures | Environment variables |
| PY007 | Predictable random tokens | CWE-338 | A02 Cryptographic Failures | `secrets` module |
| PY008 | Insecure temporary file | CWE-377 | A05 Misconfiguration | `NamedTemporaryFile` |
| PY009 | TLS verification disabled | CWE-295 | A07 Auth Failures | `ssl.create_default_context()` |
| PY010 | Bare or silent except | CWE-703 | A09 Logging Failures | Specific exceptions |
| PY011 | assert used for authorization | CWE-617 | A04 Insecure Design | Explicit exception |
| PY012 | Path traversal | CWE-22 | A01 Broken Access Control | Resolve path and confine to base directory |
| PY013 | Unsafe YAML load | CWE-502 | A08 Integrity Failures | `yaml.safe_load` |
| PY014 | Debug mode enabled | CWE-489 | A05 Misconfiguration | Disable debug |

## Sample Output

```
[vulnerable] total findings: 16  HIGH=9  MEDIUM=5  LOW=2
[secure] total findings: 0  HIGH=0  MEDIUM=0  LOW=0
Ran 26 tests ... OK
```

## How the Analyzer Works

The analyzer parses each file into an abstract syntax tree and visits every node. Rules look for dangerous calls (`eval`, `pickle.loads`, `os.system`), unsafe patterns (SQL built with f-strings, `shell=True`), and risky assignments (hardcoded secrets). Each finding includes severity, CWE, OWASP category, location, code line and a remediation hint. Rules are defined in `scanner/rules.py` and are easy to extend.

Static analysis can produce false positives and false negatives, so the results should be combined with manual review, as done in `docs/SECURITY_REVIEW_REPORT.md`.

## Upload to GitHub

```bash
cd secure-code-review
git init
git add .
git commit -m "Add secure coding review project"
git branch -M main
git remote add origin https://github.com/<your-username>/secure-code-review.git
git push -u origin main
```

Create the empty repository on GitHub first (without a README or .gitignore) so the push succeeds.

## Disclaimer

This project is for educational purposes. The vulnerable code must only be run in a local, isolated environment.
