import sqlite3

from service1.database import connect_to_db, utc_timestamp


class NotificationNotFoundError(Exception):
    pass


class UserNotFoundError(Exception):
    pass


def create_db_table():
    conn = connect_to_db()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL
                    REFERENCES users(user_id) ON DELETE NO ACTION,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                notification_type TEXT NOT NULL CHECK (notification_type IN (
                    'Incident Assignment', 'Security Alert', 'System Notification',
                    'Threat Alert', 'Vulnerability Alert'
                )),
                severity TEXT NOT NULL
                    CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
                status TEXT NOT NULL DEFAULT 'Unread'
                    CHECK (status IN ('Unread', 'Read')),
                created_date TEXT NOT NULL,
                read_date TEXT
            )
        """)
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        raise
    finally:
        conn.close()


def insert_notification(notification):
    conn = connect_to_db()
    try:
        if conn.execute(
            "SELECT 1 FROM users WHERE user_id = ?", (notification["user_id"],)
        ).fetchone() is None:
            raise UserNotFoundError()
        cursor = conn.execute(
            """INSERT INTO notifications
               (user_id, title, message, notification_type, severity, status, created_date)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (notification["user_id"], notification["title"], notification["message"],
             notification["notification_type"], notification["severity"],
             "Unread", utc_timestamp()),
        )
        row = conn.execute(
            "SELECT * FROM notifications WHERE notification_id = ?", (cursor.lastrowid,)
        ).fetchone()
        conn.commit()
        return dict(row)
    except sqlite3.IntegrityError:
        conn.rollback()
        if conn.execute(
            "SELECT 1 FROM users WHERE user_id = ?", (notification["user_id"],)
        ).fetchone() is None:
            raise UserNotFoundError() from None
        raise
    except (sqlite3.Error, UserNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


def get_notifications_by_user(user_id):
    conn = connect_to_db()
    try:
        if conn.execute(
            "SELECT 1 FROM users WHERE user_id = ?", (user_id,)
        ).fetchone() is None:
            raise UserNotFoundError()
        return [dict(row) for row in conn.execute(
            "SELECT * FROM notifications WHERE user_id = ? ORDER BY notification_id",
            (user_id,),
        ).fetchall()]
    finally:
        conn.close()


def get_notification_by_id(notification_id):
    conn = connect_to_db()
    try:
        row = conn.execute(
            "SELECT * FROM notifications WHERE notification_id = ?", (notification_id,)
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def mark_notification_read(notification_id):
    conn = connect_to_db()
    try:
        conn.execute(
            """UPDATE notifications SET status = 'Read', read_date = ?
               WHERE notification_id = ? AND status = 'Unread'""",
            (utc_timestamp(), notification_id),
        )
        row = conn.execute(
            "SELECT * FROM notifications WHERE notification_id = ?", (notification_id,)
        ).fetchone()
        if row is None:
            raise NotificationNotFoundError()
        conn.commit()
        return dict(row)
    except (sqlite3.Error, NotificationNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


def search_notifications(filters):
    conn = connect_to_db()
    try:
        rows = conn.execute(
            """SELECT * FROM notifications
               WHERE (? IS NULL OR user_id = ?)
                 AND (? IS NULL OR notification_type = ?)
                 AND (? IS NULL OR severity = ?)
                 AND (? IS NULL OR status = ?)
               ORDER BY notification_id""",
            (filters.get("user_id"), filters.get("user_id"),
             filters.get("notification_type"), filters.get("notification_type"),
             filters.get("severity"), filters.get("severity"),
             filters.get("status"), filters.get("status")),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def delete_notification(notification_id):
    conn = connect_to_db()
    try:
        cursor = conn.execute(
            "DELETE FROM notifications WHERE notification_id = ?", (notification_id,)
        )
        if cursor.rowcount == 0:
            raise NotificationNotFoundError()
        conn.commit()
    except (sqlite3.Error, NotificationNotFoundError):
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    create_db_table()
    print("Notifications table is ready.")
