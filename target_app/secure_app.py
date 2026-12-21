import ast
import hashlib
import hmac
import json
import operator
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

SECRET_KEY = os.environ.get("APP_SECRET_KEY")
ADMIN_PASSWORD = os.environ.get("APP_ADMIN_PASSWORD")
BASE_DIR = Path(__file__).resolve().parent / "data"
ITERATIONS = 200_000
HOST_PATTERN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
ALLOWED_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
}
ALLOWED_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password, stored):
    salt_hex, digest_hex = stored.split(":")
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), ITERATIONS)
    return hmac.compare_digest(candidate.hex(), digest_hex)


class UserStore:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT)"
        )

    def add_user(self, username, password, role="user"):
        self.conn.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, hash_password(password), role),
        )
        self.conn.commit()

    def login(self, username, password):
        row = self.conn.execute(
            "SELECT username, password, role FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            hash_password(password)
            return None
        if verify_password(password, row[1]):
            return (row[0], row[2])
        return None


def generate_reset_token():
    return secrets.token_urlsafe(16)


def evaluate(node):
    if isinstance(node, ast.Expression):
        return evaluate(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in ALLOWED_OPERATORS:
        return ALLOWED_OPERATORS[type(node.op)](evaluate(node.left), evaluate(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in ALLOWED_UNARY:
        return ALLOWED_UNARY[type(node.op)](evaluate(node.operand))
    raise ValueError("unsupported expression")


def calculate(expression):
    if len(expression) > 100:
        raise ValueError("expression too long")
    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise ValueError("invalid expression") from exc
    return evaluate(tree)


def load_profile(blob):
    try:
        data = json.loads(blob)
    except ValueError as exc:
        raise ValueError("invalid profile") from exc
    if not isinstance(data, dict):
        raise ValueError("invalid profile")
    return data


def read_document(name):
    target = (BASE_DIR / name).resolve()
    if not target.is_relative_to(BASE_DIR.resolve()) or not target.is_file():
        raise PermissionError("access denied")
    return target.read_text(encoding="utf-8")


def run_diagnostic(host):
    if not HOST_PATTERN.fullmatch(host):
        raise ValueError("invalid host")
    result = subprocess.run(
        [sys.executable, "-c", "import sys; print('checking', sys.argv[1])", host],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    return result.stdout


def parse_age(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def delete_user(store, requester_role, username):
    if requester_role != "admin":
        raise PermissionError("administrator role required")
    store.conn.execute("DELETE FROM users WHERE username = ?", (username,))
    store.conn.commit()


def save_note(text):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as handle:
        handle.write(text)
        return handle.name


def make_client_context():
    return ssl.create_default_context()
