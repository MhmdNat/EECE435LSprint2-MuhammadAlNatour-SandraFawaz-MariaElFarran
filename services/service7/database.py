"""Service 7 shares Service 2's database file (assets + vulnerabilities, one asset foreign key)."""
from pathlib import Path
import sqlite3
from flask import current_app, g

def get_db():
    if 'db' not in g:
        path = Path(current_app.config['DATABASE']).resolve()
        if not path.is_file():
            from vulnerabilities import APIError
            raise APIError('Service 2 database not found; configure SECURITY_DATABASE', 503)
        g.db = sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=5)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

def close_db(error=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

def initialize():
    get_db().executescript(Path(__file__).with_name('schema.sql').read_text())
