# Secure Code Review Report

## 1. Scope

| Item | Detail |
|---|---|
| Language | Python 3 |
| Application | `target_app/vulnerable_app.py` (user store, calculator, document reader, network diagnostic, profile loader, notes) |
| Methods | Manual code inspection, custom AST based static analyzer, optional Bandit scan, exploit based tests |
| Standards | OWASP Top 10 (2021), CWE |

## 2. Methodology

1. Read the code to understand data flow from untrusted input (function parameters) to sensitive sinks (database, shell, filesystem, deserializer, evaluator).
2. Run the static analyzer (`python main.py scan target_app/vulnerable_app.py`) to catch known dangerous patterns consistently.
3. Confirm each finding by writing an exploit test (`tests/test_exploits.py`) so that results are proven and not only suspected.
4. Apply fixes in `target_app/secure_app.py` and re-run the analyzer and tests to verify remediation.

## 3. Summary of Results

| Severity | Vulnerable version | Secure version |
|---|---|---|
| High | 9 | 0 |
| Medium | 5 | 0 |
| Low | 2 | 0 |
| Total | 16 | 0 |

## 4. Detailed Findings

### F1. SQL Injection (High, CWE-89, A03)

- Location: `UserStore.add_user`, `UserStore.login`, `delete_user`
- Issue: SQL statements are built with f-strings from user input.
- Proof: `login("alice' --", "anything")` returns a valid user without the password.
- Remediation: Use parameterized queries (`?` placeholders). Applied in `secure_app.py`.

### F2. Code Injection through eval (High, CWE-95, A03)

- Location: `calculate`
- Issue: `eval` executes arbitrary expressions.
- Proof: `calculate("__import__('os').getcwd()")` runs Python code.
- Remediation: Parse with `ast` and allow only numeric constants and arithmetic operators, with a length limit.

### F3. Insecure Deserialization (High, CWE-502, A08)

- Location: `load_profile`
- Issue: `pickle.loads` executes attacker controlled callables.
- Proof: A crafted pickle returns the output of an arbitrary function call.
- Remediation: Accept JSON only and validate that the result is a dictionary.

### F4. OS Command Injection (High, CWE-78, A03)

- Location: `run_diagnostic`
- Issue: User input is placed in a command string executed with `shell=True`.
- Proof: Host value `localhost && echo INJECTED` runs a second command.
- Remediation: Validate the host with a strict pattern and run with an argument list and no shell.

### F5. Hardcoded Credentials (High, CWE-798, A07)

- Location: `SECRET_KEY`, `ADMIN_PASSWORD`
- Issue: Secrets stored in source code are exposed to anyone with repository access and remain in history.
- Remediation: Read from environment variables or a secret manager, rotate exposed values and scan history for leaks.

### F6. TLS Verification Disabled (High, CWE-295, A07)

- Location: `make_client_context`
- Issue: Unverified context allows man-in-the-middle attacks.
- Remediation: Use `ssl.create_default_context()`.

### F7. Weak Password Hashing (Medium, CWE-328, A02)

- Location: `UserStore.add_user`, `UserStore.login`
- Issue: Unsalted MD5 is fast to brute force and identical passwords produce identical hashes.
- Remediation: PBKDF2-HMAC-SHA256 with a random 16 byte salt and 200,000 iterations, compared with `hmac.compare_digest`. Argon2 or bcrypt are also good choices.

### F8. Predictable Reset Tokens (Medium, CWE-338, A02)

- Location: `generate_reset_token`
- Issue: The `random` module is not cryptographically secure.
- Remediation: Use `secrets.token_urlsafe`.

### F9. Path Traversal (Medium, CWE-22, A01)

- Location: `read_document`
- Issue: `../` sequences escape the intended directory.
- Proof: `read_document("../secret_config.txt")` returns a protected file.
- Remediation: Resolve the full path and verify it is inside the base directory.

### F10. Insecure Temporary File (Medium, CWE-377, A05)

- Location: `save_note`
- Issue: `tempfile.mktemp` is vulnerable to race conditions and symlink attacks.
- Remediation: Use `NamedTemporaryFile`.

### F11. Assert Used for Authorization (Low, CWE-617, A04)

- Location: `delete_user`
- Issue: Assertions are removed when Python runs with `-O`, which disables the access check.
- Remediation: Raise `PermissionError` explicitly.

### F12. Bare Except That Swallows Errors (Low, CWE-703, A09)

- Location: `parse_age`
- Issue: Hides failures and makes incidents harder to detect.
- Remediation: Catch `TypeError` and `ValueError` only.

## 5. Secure Coding Best Practices

- Treat all external input as untrusted and validate it with allow lists.
- Separate code from data: use parameterized queries, argument lists and data-only formats.
- Never use `eval`, `exec`, `pickle` or `yaml.load` on untrusted data.
- Store passwords with a slow, salted algorithm and compare hashes in constant time.
- Use the `secrets` module for tokens and keys.
- Keep secrets out of source control and rotate them if leaked.
- Keep TLS verification enabled.
- Enforce authorization with explicit checks, never with `assert`.
- Apply least privilege to files, database accounts and processes.
- Handle exceptions specifically and log security events without leaking sensitive data.
- Keep dependencies updated and scan them (for example `pip-audit`).
- Automate static analysis in CI and pair it with peer code review.

## 6. Tools

| Tool | Purpose |
|---|---|
| Custom analyzer (`scanner/`) | AST based detection of 14 vulnerability patterns |
| Bandit (optional) | Independent Python security linter |
| `unittest` | Exploit and fix verification |
| pip-audit (recommended) | Dependency vulnerability scanning |

## 7. Conclusion

The original application contained 16 findings across injection, cryptography, secrets management, access control and error handling categories. All were confirmed with working exploits and remediated in the secure version, which produces zero findings and passes all verification tests.
