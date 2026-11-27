import os
import re
import sqlite3
from contextlib import closing
from flask import current_app, request, session, redirect, url_for, render_template, flash, abort
from flask_login import current_user, login_required, logout_user
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from app.models import db, User
from app.security_logger import security_logger
from app.extensions import limiter

ROLES = ('student', 'lecturer', 'admin', 'it')

def migrate_accounts(app):
    with app.app_context():
        db.create_all()
        columns = {r[1] for r in db.session.execute(text('PRAGMA table_info(user)'))}
        for name, definition in [('university_id','VARCHAR(50)'), ('suspended','BOOLEAN NOT NULL DEFAULT 0'), ('must_change_password','BOOLEAN NOT NULL DEFAULT 0'), ('session_version','INTEGER NOT NULL DEFAULT 0')]:
            if name not in columns:
                db.session.execute(text(f'ALTER TABLE user ADD COLUMN {name} {definition}'))
        db.session.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS ix_user_university_id ON user(university_id)'))
        db.session.commit()

def enforce_account():
    if not current_user.is_authenticated:
        return
    if current_user.suspended or session.get('account_version') != current_user.session_version:
        logout_user(); session.clear()
        return redirect(url_for('main.login'))
    if current_user.must_change_password and request.endpoint not in ('main.change_password','main.logout','static'):
        return redirect(url_for('main.change_password'))

def unlock(uid):
    with closing(sqlite3.connect(os.path.join(current_app.instance_path,'login_security.db'), timeout=10)) as conn, conn:
        conn.execute('CREATE TABLE IF NOT EXISTS attempts (user_id INTEGER PRIMARY KEY, failures INTEGER NOT NULL, until REAL NOT NULL)')
        conn.execute('DELETE FROM attempts WHERE user_id=?',(uid,))

def valid_password(p):
    return 12 <= len(p) <= 128

def register_routes(main):
    @main.route('/users', methods=['GET','POST'])
    @login_required
    def manage_users():
        if current_user.role != 'admin': abort(403)
        if request.method == 'POST':
            return save_user(None)
        q = request.args.get('q','').strip()[:120]
        role = request.args.get('role','')
        status = request.args.get('status','')
        query = User.query
        if q: query = query.filter(db.or_(User.name.contains(q, autoescape=True), User.email.contains(q, autoescape=True), User.university_id.contains(q, autoescape=True)))
        if role in ROLES: query = query.filter_by(role=role)
        if status in ('active','suspended'): query = query.filter_by(suspended=status=='suspended')
        return render_template('users.html', users=query.order_by(User.id).all(), roles=ROLES)

    def save_user(user):
        name = request.form.get('name','').strip()
        email = request.form.get('email','').strip().lower()
        uid = request.form.get('university_id','').strip().upper()
        role = request.form.get('role','')
        password = request.form.get('password','')
        target = url_for('main.edit_user', user_id=user.id) if user else url_for('main.manage_users')
        if not (0<len(name)<=100 and 0<len(email)<=120 and re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email) and re.fullmatch(r'[A-Z0-9_-]{1,50}',uid) and role in ROLES and (not password or valid_password(password)) and (user or password)):
            flash('Check all fields. Temporary passwords must have 12 to 128 characters.'); return redirect(target)
        if user and user.id == current_user.id and (role != user.role or password):
            flash('Use your own password settings. You cannot change your own role.'); return redirect(target)
        if user and role != user.role and (user.courses_taught or user.enrolments or user.submissions or user.grades_given or user.created_assignments or user.uploaded_materials):
            flash('Role change blocked because this account has academic records.'); return redirect(target)
        if not user:
            user = User(); db.session.add(user); user.session_version=0
        user.name, user.email, user.university_id, user.role = name,email,uid,role
        if password:
            user.set_password(password); user.must_change_password=True
        user.session_version += 1
        try: db.session.commit()
        except IntegrityError:
            db.session.rollback(); flash('Email or university ID already exists.'); return redirect(target)
        security_logger.info(f'Admin {current_user.id} saved account {user.id}')
        if user.id == current_user.id: session['account_version']=user.session_version
        flash('Account saved.'); return redirect(url_for('main.manage_users'))

    @main.route('/users/<int:user_id>/edit', methods=['GET','POST'])
    @login_required
    def edit_user(user_id):
        if current_user.role != 'admin': abort(403)
        user = db.get_or_404(User,user_id)
        if request.method=='POST': return save_user(user)
        return render_template('edit_user.html', user=user, roles=ROLES)

    @main.post('/users/<int:user_id>/action')
    @login_required
    @limiter.limit('10 per minute')
    def account_action(user_id):
        if current_user.role != 'admin' or current_user.id == user_id: abort(403)
        user = db.get_or_404(User,user_id)
        action = request.form.get('action')
        if not current_user.check_password(request.form.get('admin_password','')[:128]):
            flash('Administrator password incorrect.'); return redirect(url_for('main.edit_user',user_id=user_id))
        if action=='suspend': user.suspended=True
        elif action=='reactivate': user.suspended=False
        elif action=='unlock': unlock(user.id)
        elif action=='reset_mfa':
            password=request.form.get('temporary_password','')
            if not valid_password(password):
                flash('2FA reset requires a new temporary password of 12 to 128 characters.'); return redirect(url_for('main.edit_user',user_id=user_id))
            user.set_password(password); user.must_change_password=True
            db.session.execute(text('DELETE FROM mfa WHERE user_id=:uid'),{'uid':user.id})
        else: abort(400)
        user.session_version+=1; db.session.commit()
        security_logger.info(f'Admin {current_user.id} action {action} on account {user.id}')
        flash('Account action completed.'); return redirect(url_for('main.edit_user',user_id=user_id))

    @main.route('/change-password', methods=['GET','POST'])
    @login_required
    @limiter.limit('5 per minute', methods=['POST'])
    def change_password():
        if request.method=='POST':
            old=request.form.get('old',''); new=request.form.get('new','')
            if len(old)>128 or not current_user.check_password(old) or not valid_password(new) or new==old or new!=request.form.get('confirm'):
                flash('Check your current password and choose a different matching password of 12 to 128 characters.')
            else:
                current_user.set_password(new); current_user.must_change_password=False; current_user.session_version+=1; db.session.commit()
                security_logger.info(f'Password changed for account {current_user.id}')
                logout_user(); session.clear(); flash('Password changed. Sign in again.'); return redirect(url_for('main.login'))
        return render_template('change_password.html')
