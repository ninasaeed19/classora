import base64
import hashlib
import io
import json
import secrets
import time
from datetime import datetime, timezone

import pyotp
import qrcode
from cryptography.fernet import Fernet
from flask import current_app, session, request, redirect, url_for, render_template, flash
from flask_login import current_user, login_user, login_required
from sqlalchemy import text
from app.models import db, User
from app.extensions import limiter
from app.security_logger import security_logger


def cipher():
    key = hashlib.sha256(('classora-mfa:' + current_app.config['SECRET_KEY']).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def init_mfa(app):
    with app.app_context():
        db.session.execute(text('CREATE TABLE IF NOT EXISTS mfa (user_id INTEGER PRIMARY KEY, secret TEXT NOT NULL, last_step INTEGER NOT NULL, recovery TEXT NOT NULL)'))
        db.session.commit()


def record(uid):
    return db.session.execute(text('SELECT * FROM mfa WHERE user_id=:uid'), {'uid': uid}).mappings().first()


def required(user):
    return user.role in ('admin', 'lecturer', 'it')


def start(user):
    session.clear()
    session['mfa_uid'] = user.id
    session['mfa_version'] = user.session_version
    session['mfa_until'] = time.time() + 300
    session['mfa_attempts'] = 0
    return redirect(url_for('main.mfa_verify' if record(user.id) else 'main.mfa_setup'))


def pending():
    if session.get('mfa_until', 0) < time.time() or session.get('mfa_attempts', 0) >= 5:
        session.clear()
        return None
    user = db.session.get(User, session.get('mfa_uid')) if session.get('mfa_uid') else None
    return user if user and not user.suspended and user.session_version == session.get('mfa_version') else None


def step_for(secret, code):
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    now = int(time.time()) // 30
    for step in (now, now-1, now+1):
        if secrets.compare_digest(totp.at(step*30), code):
            return step
    return None


def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def finish(user):
    session.clear()
    session.permanent = True
    login_user(user)
    session["mfa_verified"] = True
    session["account_version"] = user.session_version
    security_logger.info(f'MFA login successful: User ID {user.id}')


def register_routes(main):
    @main.route('/security', methods=['GET', 'POST'])
    @login_required
    @limiter.limit('5 per minute', methods=['POST'])
    def mfa_settings():
        enabled = bool(record(current_user.id))
        if request.method == 'POST' and not enabled:
            if not current_user.check_password(request.form.get('password', '')[:129]):
                flash('Incorrect password.')
            else:
                uid = current_user.id
                from flask_login import logout_user
                logout_user()
                return start(db.session.get(User, uid))
        return render_template('mfa_settings.html', enabled=enabled)

    @main.route('/mfa/setup', methods=['GET', 'POST'])
    @limiter.limit('5 per minute', methods=['POST'])
    def mfa_setup():
        user = pending()
        if not user:
            return redirect(url_for('main.login'))
        if record(user.id):
            return redirect(url_for('main.mfa_verify'))
        if 'mfa_setup_secret' not in session:
            session['mfa_setup_secret'] = cipher().encrypt(pyotp.random_base32().encode()).decode()
        secret = cipher().decrypt(session['mfa_setup_secret'].encode()).decode()
        if request.method == 'POST':
            session['mfa_attempts'] += 1
            step = step_for(secret, request.form.get('code', '').strip())
            if step is not None:
                codes = [secrets.token_hex(10) for _ in range(8)]
                result = db.session.execute(text('INSERT OR IGNORE INTO mfa VALUES (:uid,:secret,:step,:recovery)'), {'uid':user.id,'secret':session['mfa_setup_secret'],'step':step,'recovery':json.dumps([digest(c) for c in codes])})
                db.session.commit()
                if result.rowcount != 1:
                    return redirect(url_for('main.mfa_verify'))
                finish(user)
                security_logger.info(f'MFA enabled: User ID {user.id}')
                return render_template('mfa_recovery.html', codes=codes)
            security_logger.warning(f'MFA setup failed: User ID {user.id}')
            flash('Invalid code.')
        image = qrcode.make(pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name='Classora'))
        buf = io.BytesIO()
        image.save(buf, format='PNG')
        return render_template('mfa_prompt.html', setup=True, secret=secret, qr=base64.b64encode(buf.getvalue()).decode())

    @main.route('/mfa/verify', methods=['GET', 'POST'])
    @limiter.limit('5 per minute', methods=['POST'])
    def mfa_verify():
        user = pending()
        if not user:
            return redirect(url_for('main.login'))
        row = record(user.id)
        if not row:
            return redirect(url_for('main.mfa_setup'))
        if request.method == 'POST':
            session['mfa_attempts'] += 1
            code = request.form.get('code', '').strip().lower()
            step = step_for(cipher().decrypt(row['secret'].encode()).decode(), code)
            result = None
            if step is not None:
                result = db.session.execute(text('UPDATE mfa SET last_step=:step WHERE user_id=:uid AND last_step < :step'), {'step':step,'uid':user.id})
            elif digest(code) in json.loads(row['recovery']):
                remaining = json.loads(row['recovery']); remaining.remove(digest(code))
                result = db.session.execute(text('UPDATE mfa SET recovery=:new WHERE user_id=:uid AND recovery=:old'), {'new':json.dumps(remaining),'uid':user.id,'old':row['recovery']})
            db.session.commit()
            if result is not None and result.rowcount == 1:
                finish(user)
                return redirect(url_for('main.dashboard'))
            security_logger.warning(f'MFA verification failed: User ID {user.id}')
            flash('Invalid or already used code.')
        return render_template('mfa_prompt.html', setup=False)
