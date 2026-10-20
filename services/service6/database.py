from pathlib import Path
import sqlite3
from flask import current_app,g

def get_db():
    if 'db' not in g:
        g.db=sqlite3.connect(current_app.config['DATABASE']);g.db.row_factory=sqlite3.Row
    return g.db

def close_db(error=None):
    db=g.pop('db',None)
    if db is not None:db.close()

def initialize():
    get_db().executescript(Path(__file__).with_name('schema.sql').read_text())
