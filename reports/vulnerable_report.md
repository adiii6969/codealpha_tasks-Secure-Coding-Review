# Secure Code Review: vulnerable application

Generated: 2026-12-21 12:29

Total findings: 16

| Severity | Count |
|---|---|
| HIGH | 9 |
| MEDIUM | 5 |
| LOW | 2 |

## Findings

### 1. [HIGH] Hardcoded credential or secret (PY006)

- Location: `target_app/vulnerable_app.py:11`
- CWE: CWE-798
- OWASP: A07:2021 Identification and Authentication Failures

```python
SECRET_KEY = "super-secret-key-123"
```

Remediation: Load secrets from environment variables or a secret manager and rotate any exposed value.

### 2. [HIGH] Hardcoded credential or secret (PY006)

- Location: `target_app/vulnerable_app.py:12`
- CWE: CWE-798
- OWASP: A07:2021 Identification and Authentication Failures

```python
ADMIN_PASSWORD = "admin123"
```

Remediation: Load secrets from environment variables or a secret manager and rotate any exposed value.

### 3. [HIGH] SQL injection via string built query (PY005)

- Location: `target_app/vulnerable_app.py:25`
- CWE: CWE-89
- OWASP: A03:2021 Injection

```python
self.conn.execute(
```

Remediation: Use parameterized queries with placeholders and pass values separately.

### 4. [HIGH] SQL injection via string built query (PY005)

- Location: `target_app/vulnerable_app.py:33`
- CWE: CWE-89
- OWASP: A03:2021 Injection

```python
return self.conn.execute(query).fetchone()
```

Remediation: Use parameterized queries with placeholders and pass values separately.

### 5. [HIGH] Use of eval/exec on dynamic input (PY001)

- Location: `target_app/vulnerable_app.py:41`
- CWE: CWE-95
- OWASP: A03:2021 Injection

```python
return eval(expression)
```

Remediation: Never evaluate user input. Use ast.literal_eval or a whitelist based expression parser.

### 6. [HIGH] Insecure deserialization (PY002)

- Location: `target_app/vulnerable_app.py:45`
- CWE: CWE-502
- OWASP: A08:2021 Software and Data Integrity Failures

```python
return pickle.loads(blob)
```

Remediation: Use a data-only format such as JSON and validate the structure after parsing.

### 7. [HIGH] OS command injection risk (PY003)

- Location: `target_app/vulnerable_app.py:54`
- CWE: CWE-78
- OWASP: A03:2021 Injection

```python
result = subprocess.run(f"echo checking {host}", shell=True, capture_output=True, text=True)
```

Remediation: Pass arguments as a list with shell=False and validate input against a strict pattern.

### 8. [HIGH] SQL injection via string built query (PY005)

- Location: `target_app/vulnerable_app.py:68`
- CWE: CWE-89
- OWASP: A03:2021 Injection

```python
store.conn.execute(f"DELETE FROM users WHERE username = '{username}'")
```

Remediation: Use parameterized queries with placeholders and pass values separately.

### 9. [HIGH] TLS certificate verification disabled (PY009)

- Location: `target_app/vulnerable_app.py:80`
- CWE: CWE-295
- OWASP: A07:2021 Identification and Authentication Failures

```python
return ssl._create_unverified_context()
```

Remediation: Use ssl.create_default_context() and keep certificate and hostname verification enabled.

### 10. [MEDIUM] Weak hash algorithm (PY004)

- Location: `target_app/vulnerable_app.py:24`
- CWE: CWE-328
- OWASP: A02:2021 Cryptographic Failures

```python
digest = hashlib.md5(password.encode()).hexdigest()
```

Remediation: Hash passwords with PBKDF2, bcrypt or Argon2 and a unique salt. Use SHA-256 or stronger for integrity checks.

### 11. [MEDIUM] Weak hash algorithm (PY004)

- Location: `target_app/vulnerable_app.py:31`
- CWE: CWE-328
- OWASP: A02:2021 Cryptographic Failures

```python
digest = hashlib.md5(password.encode()).hexdigest()
```

Remediation: Hash passwords with PBKDF2, bcrypt or Argon2 and a unique salt. Use SHA-256 or stronger for integrity checks.

### 12. [MEDIUM] Non-cryptographic random generator (PY007)

- Location: `target_app/vulnerable_app.py:37`
- CWE: CWE-338
- OWASP: A02:2021 Cryptographic Failures

```python
return "".join(random.choices(string.ascii_letters + string.digits, k=16))
```

Remediation: Use the secrets module for tokens, passwords and any security sensitive value.

### 13. [MEDIUM] Possible path traversal in file access (PY012)

- Location: `target_app/vulnerable_app.py:49`
- CWE: CWE-22
- OWASP: A01:2021 Broken Access Control

```python
with open(os.path.join(BASE_DIR, name)) as handle:
```

Remediation: Resolve the final path and confirm it stays inside the allowed base directory before opening it.

### 14. [MEDIUM] Insecure temporary file creation (PY008)

- Location: `target_app/vulnerable_app.py:73`
- CWE: CWE-377
- OWASP: A05:2021 Security Misconfiguration

```python
path = tempfile.mktemp(suffix=".txt")
```

Remediation: Use tempfile.NamedTemporaryFile or tempfile.mkstemp which create files atomically.

### 15. [LOW] Bare or silent exception handler (PY010)

- Location: `target_app/vulnerable_app.py:61`
- CWE: CWE-703
- OWASP: A09:2021 Security Logging and Monitoring Failures

```python
except:
```

Remediation: Catch specific exceptions, handle them explicitly and log security relevant failures.

### 16. [LOW] Assert used in application logic (PY011)

- Location: `target_app/vulnerable_app.py:67`
- CWE: CWE-617
- OWASP: A04:2021 Insecure Design

```python
assert requester_role == "admin"
```

Remediation: Asserts are removed with python -O. Use explicit checks that raise exceptions for validation and authorization.
