import argparse
import os
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from werkzeug.security import check_password_hash, generate_password_hash


REPO_ROOT = Path(__file__).resolve().parents[2]  # repository root (services/service1/database.py)


class DuplicateUserError(Exception):
    def __init__(self, field):
        self.field = field
        super().__init__(field)


class UserNotFoundError(Exception):
    pass


class ReferencedUserError(Exception):
    pass


class InactiveAccountError(Exception):
    pass


def utc_timestamp():
    return datetime.now(timezone.utc).isoformat()


def connect_to_db():
    path = Path(os.environ.get("DATABASE_PATH") or REPO_ROOT / "database.db")
    if not path.is_absolute():
        path = REPO_ROOT / path
    conn = sqlite3.connect(path, timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn
    except sqlite3.Error:
        conn.close()
        raise


def create_db_table():
    conn = connect_to_db()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                username TEXT NOT NULL COLLATE BINARY UNIQUE,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                department TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN (
                    'Security Administrator', 'Security Analyst',
                    'Regular Employee/User', 'Auditor'
                )),
                account_status TEXT NOT NULL DEFAULT 'Active'
                    CHECK (account_status IN ('Active', 'Inactive', 'Suspended')),
                created_date TEXT NOT NULL,
                last_login_date TEXT
            )
        """)
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_users():
    conn = connect_to_db()
    try:
        rows = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users ORDER BY user_id"""
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_user_by_id(user_id):
    conn = connect_to_db()
    try:
        row = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users WHERE user_id = ?""",
            (user_id,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def get_user_by_username(username):
    conn = connect_to_db()
    try:
        row = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users WHERE username = ?""",
            (username,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def get_user_by_identifier(identifier):
    conn = connect_to_db()
    try:
        row = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users WHERE username = ? OR email = ?""",
            (identifier, identifier),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def insert_user(user, *, account_status="Active"):
    conn = connect_to_db()
    try:
        cursor = conn.execute(
            """INSERT INTO users
               (full_name, username, email, password_hash, department, role,
                account_status, created_date)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (user["full_name"], user["username"], user["email"],
             user["password_hash"], user["department"], user["role"],
             account_status, utc_timestamp()),
        )
        row = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users WHERE user_id = ?""",
            (cursor.lastrowid,),
        ).fetchone()
        conn.commit()
        return dict(row)
    except sqlite3.IntegrityError:
        conn.rollback()
        if conn.execute("SELECT 1 FROM users WHERE username = ?",
                        (user["username"],)).fetchone():
            raise DuplicateUserError("Username") from None
        if conn.execute("SELECT 1 FROM users WHERE email = ?",
                        (user["email"],)).fetchone():
            raise DuplicateUserError("Email") from None
        raise
    except sqlite3.Error:
        conn.rollback()
        raise
    finally:
        conn.close()


def update_user(user_id, changes):
    conn = connect_to_db()
    try:
        cursor = conn.execute(
            """UPDATE users SET
               full_name = COALESCE(?, full_name),
               email = COALESCE(?, email),
               department = COALESCE(?, department)
               WHERE user_id = ?""",
            (changes.get("full_name"), changes.get("email"),
             changes.get("department"), user_id),
        )
        if cursor.rowcount == 0:
            raise UserNotFoundError()
        row = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users WHERE user_id = ?""",
            (user_id,),
        ).fetchone()
        conn.commit()
        return dict(row)
    except sqlite3.IntegrityError:
        conn.rollback()
        if "email" in changes and conn.execute(
            "SELECT 1 FROM users WHERE email = ? AND user_id != ?",
            (changes["email"], user_id),
        ).fetchone():
            raise DuplicateUserError("Email") from None
        raise
    except (sqlite3.Error, UserNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


def update_user_role(user_id, role):
    conn = connect_to_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users WHERE user_id = ?""",
            (user_id,),
        ).fetchone()
        if row is None:
            raise UserNotFoundError()
        old_role = row["role"]
        changed = old_role != role
        if changed:
            conn.execute("UPDATE users SET role = ? WHERE user_id = ?", (role, user_id))
            row = conn.execute(
                """SELECT user_id, full_name, username, email, department, role,
                          account_status, created_date, last_login_date
                   FROM users WHERE user_id = ?""",
                (user_id,),
            ).fetchone()
        conn.commit()
        return dict(row), old_role, changed
    except (sqlite3.Error, UserNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


def delete_user(user_id):
    conn = connect_to_db()
    try:
        cursor = conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
        if cursor.rowcount == 0:
            raise UserNotFoundError()
        conn.commit()
    except sqlite3.IntegrityError as error:
        conn.rollback()
        if error.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
            raise ReferencedUserError() from None
        raise
    except (sqlite3.Error, UserNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


def login_user(identifier, password):
    conn = connect_to_db()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier),
        ).fetchone()
        if row is None or not check_password_hash(row["password_hash"], password):
            return None
        if row["account_status"] != "Active":
            raise InactiveAccountError()
        conn.execute("UPDATE users SET last_login_date = ? WHERE user_id = ?",
                     (utc_timestamp(), row["user_id"]))
        public_row = conn.execute(
            """SELECT user_id, full_name, username, email, department, role,
                      account_status, created_date, last_login_date
               FROM users WHERE user_id = ?""",
            (row["user_id"],),
        ).fetchone()
        conn.commit()
        return dict(public_row)
    except (sqlite3.Error, InactiveAccountError):
        conn.rollback()
        raise
    finally:
        conn.close()


def seed_test_users():
    password = os.environ.get("SEED_PASSWORD")
    if password is None:
        print("SEED_PASSWORD is required; no changes made.")
        return 1
    if not password.strip() or len(password) < 12:
        print("SEED_PASSWORD must be nonblank and at least 12 characters; no changes made.")
        return 1

    accounts = (
        ("seed_admin", "Security Administrator", "Active"),
        ("seed_analyst", "Security Analyst", "Active"),
        ("seed_employee", "Regular Employee/User", "Active"),
        ("seed_auditor", "Auditor", "Active"),
        ("seed_inactive", "Regular Employee/User", "Inactive"),
        ("seed_suspended", "Regular Employee/User", "Suspended"),
    )
    create_db_table()
    for username, role, status in accounts:
        user = {
            "full_name": "Seed " + username.removeprefix("seed_").capitalize(),
            "username": username,
            "email": username + "@example.com",
            "password_hash": generate_password_hash(password),
            "department": "Security",
            "role": role,
        }
        try:
            insert_user(user, account_status=status)
        except DuplicateUserError:
            print(f"{username}: skipped")
        else:
            print(f"{username}: created")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed-test-users", action="store_true")
    arguments = parser.parse_args()
    if arguments.seed_test_users:
        try:
            raise SystemExit(seed_test_users())
        except sqlite3.Error:
            print("Unable to seed test users; check the database path and write access.")
            raise SystemExit(1) from None
    else:
        create_db_table()
        print("Users table is ready.")
