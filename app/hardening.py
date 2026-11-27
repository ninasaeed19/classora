import os
import sqlite3
import time
import zipfile
from flask import current_app
from contextlib import closing


def login_attempt(user_id, success=None):
    """Persistent account lockout, separate from the existing LMS database."""
    path = os.path.join(current_app.instance_path, 'login_security.db')
    with closing(sqlite3.connect(path, timeout=10)) as conn, conn:
        conn.execute('CREATE TABLE IF NOT EXISTS attempts (user_id INTEGER PRIMARY KEY, failures INTEGER NOT NULL, until REAL NOT NULL)')
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT failures, until FROM attempts WHERE user_id=?', (user_id,)).fetchone()
        now = time.time()
        failures, until = row or (0, 0)
        if until > now:
            return False
        if until:
            failures = 0
        if success is True:
            conn.execute('DELETE FROM attempts WHERE user_id=?', (user_id,))
        elif success is False:
            failures += 1
            conn.execute('INSERT OR REPLACE INTO attempts VALUES (?, ?, ?)', (user_id, failures, now + 900 if failures >= 5 else 0))
        return True


def valid_upload(file, name):
    stream = file.stream
    ext = name.rsplit('.', 1)[-1].lower()
    try:
        stream.seek(0)
        head = stream.read(8)
        if ext == 'pdf':
            return head.startswith(b'%PDF-')
        if ext in ('docx', 'pptx'):
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                entries = archive.infolist()
                if len(entries) > 5000 or sum(e.file_size for e in entries) > 100 * 1024 * 1024:
                    return False
                names = set(archive.namelist())
                required = 'word/document.xml' if ext == 'docx' else 'ppt/presentation.xml'
                return required in names and '[Content_Types].xml' in names and not any('vbaproject' in n.lower() for n in names)
        return False
    except (OSError, ValueError, zipfile.BadZipFile):
        return False
    finally:
        stream.seek(0)
