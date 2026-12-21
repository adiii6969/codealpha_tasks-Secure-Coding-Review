import hashlib
import os
import pickle
import random
import sqlite3
import ssl
import string
import subprocess
import tempfile

SECRET_KEY = "super-secret-key-123"
ADMIN_PASSWORD = "admin123"
BASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


class UserStore:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
        )

    def add_user(self, username, password, role="user"):
        digest = hashlib.md5(password.encode()).hexdigest()
        self.conn.execute(
            f"INSERT INTO users (username, password, role) VALUES ('{username}', '{digest}', '{role}')"
        )
        self.conn.commit()

    def login(self, username, password):
        digest = hashlib.md5(password.encode()).hexdigest()
        query = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{digest}'"
        return self.conn.execute(query).fetchone()


def generate_reset_token():
    return "".join(random.choices(string.ascii_letters + string.digits, k=16))


def calculate(expression):
    return eval(expression)


def load_profile(blob):
    return pickle.loads(blob)


def read_document(name):
    with open(os.path.join(BASE_DIR, name)) as handle:
        return handle.read()


def run_diagnostic(host):
    result = subprocess.run(f"echo checking {host}", shell=True, capture_output=True, text=True)
    return result.stdout


def parse_age(value):
    try:
        return int(value)
    except:
        pass
    return 0


def delete_user(store, requester_role, username):
    assert requester_role == "admin"
    store.conn.execute(f"DELETE FROM users WHERE username = '{username}'")
    store.conn.commit()


def save_note(text):
    path = tempfile.mktemp(suffix=".txt")
    with open(path, "w") as handle:
        handle.write(text)
    return path


def make_client_context():
    return ssl._create_unverified_context()
