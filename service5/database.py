import sqlite3

from service1.database import connect_to_db, utc_timestamp


class LogNotFoundError(Exception):
    pass


class UserNotFoundError(Exception):
    pass


def create_db_table():
    conn = connect_to_db()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(user_id) ON DELETE NO ACTION,
                action TEXT NOT NULL,
                description TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (
                    severity IN ('Information', 'Warning', 'Error', 'Critical')
                ),
                related_service TEXT NOT NULL
            )
        """)
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        raise
    finally:
        conn.close()


def _insert_log(conn, log):
    if log["user_id"] is not None and conn.execute(
        "SELECT 1 FROM users WHERE user_id = ?", (log["user_id"],)
    ).fetchone() is None:
        raise UserNotFoundError()
    cursor = conn.execute(
        """INSERT INTO logs
           (user_id, action, description, timestamp, severity, related_service)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (log["user_id"], log["action"], log["description"], utc_timestamp(),
         log["severity"], log["related_service"]),
    )
    row = conn.execute(
        "SELECT * FROM logs WHERE log_id = ?", (cursor.lastrowid,)
    ).fetchone()
    return dict(row)


def insert_log(log):
    conn = connect_to_db()
    try:
        inserted = _insert_log(conn, log)
        conn.commit()
        return inserted
    except sqlite3.IntegrityError:
        conn.rollback()
        if log["user_id"] is not None and conn.execute(
            "SELECT 1 FROM users WHERE user_id = ?", (log["user_id"],)
        ).fetchone() is None:
            raise UserNotFoundError() from None
        raise
    except (sqlite3.Error, UserNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


def get_logs():
    conn = connect_to_db()
    try:
        return [dict(row) for row in conn.execute(
            "SELECT * FROM logs ORDER BY log_id"
        ).fetchall()]
    finally:
        conn.close()


def get_log_by_id(log_id):
    conn = connect_to_db()
    try:
        row = conn.execute(
            "SELECT * FROM logs WHERE log_id = ?", (log_id,)
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def search_logs(filters):
    conn = connect_to_db()
    try:
        rows = conn.execute(
            """SELECT * FROM logs
               WHERE (? IS NULL OR user_id = ?)
                 AND (? IS NULL OR substr(timestamp, 1, 10) = ?)
                 AND (? IS NULL OR action = ?)
                 AND (? IS NULL OR severity = ?)
                 AND (? IS NULL OR related_service = ?)
               ORDER BY log_id""",
            (filters.get("user_id"), filters.get("user_id"),
             filters.get("date"), filters.get("date"),
             filters.get("action"), filters.get("action"),
             filters.get("severity"), filters.get("severity"),
             filters.get("related_service"), filters.get("related_service")),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def delete_log(log_id, actor_id):
    conn = connect_to_db()
    try:
        cursor = conn.execute("DELETE FROM logs WHERE log_id = ?", (log_id,))
        if cursor.rowcount == 0:
            raise LogNotFoundError()
        _insert_log(conn, {
            "user_id": actor_id,
            "action": "Data modification operations",
            "description": f"Deleted log {log_id}.",
            "severity": "Information",
            "related_service": "Security Audit Logging Service",
        })
        conn.commit()
    except (sqlite3.Error, LogNotFoundError, UserNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


def get_logs_by_user(user_id):
    conn = connect_to_db()
    try:
        if conn.execute(
            "SELECT 1 FROM users WHERE user_id = ?", (user_id,)
        ).fetchone() is None:
            raise UserNotFoundError()
        return [dict(row) for row in conn.execute(
            "SELECT * FROM logs WHERE user_id = ? ORDER BY log_id", (user_id,)
        ).fetchall()]
    finally:
        conn.close()


if __name__ == "__main__":
    create_db_table()
    print("Logs table is ready.")
