
import re
from functools import wraps

from flask import Blueprint, render_template, request, redirect, url_for, flash, abort, session
from flask_login import login_user, logout_user, login_required, current_user
from app.models import db, User
from app.extensions import limiter
from app.security_logger import security_logger

main = Blueprint("main", __name__)


def validate_user_input(name, email, password):
    if not name or not email or not password:
        return "Please fill in all fields."

    if len(name) > 100:
        return "Name must be less than 100 characters."

    if len(email) > 120:
        return "Email must be less than 120 characters."

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return "Please enter a valid email address."

    if len(password) < 8:
        return "Password must be at least 8 characters."

    if len(password) > 128:
        return "Password must be less than 128 characters."

    return None


def role_required(*roles):
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            if current_user.role not in roles:
                security_logger.warning(
                    f"Unauthorized access attempt: User ID {current_user.id}, "
                    f"Role: {current_user.role}, Page: {request.path}"
                )
                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator


@main.route("/")
def home():
    return render_template("home.html")


@main.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        error = validate_user_input(name, email, password)

        if error:
            flash(error)
            return redirect(url_for("main.register"))

        existing_user = User.query.filter_by(email=email).first()

        if existing_user:
            flash("This email is already registered.")
            return redirect(url_for("main.register"))

        user = User(name=name, email=email, role="student")
        user.set_password(password)

        db.session.add(user)
        db.session.commit()

        security_logger.info(
            f"New account registered: User ID {user.id}"
        )

        flash("Your account has been created successfully!")
        return redirect(url_for("main.login"))

    return render_template("register.html")


@main.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            session.permanent = True

            security_logger.info(
                f"Successful login: User ID {user.id}"
            )

            login_user(user)
            flash("Welcome back!")
            return redirect(url_for("main.dashboard"))

        security_logger.warning(
            f"Failed login attempt from IP: {request.remote_addr}"
        )

        flash("Incorrect email or password.")

    return render_template("login.html")


@main.route("/logout", methods=["POST"])
@login_required
def logout():
    security_logger.info(
        f"User logged out: User ID {current_user.id}"
    )

    logout_user()
    session.clear()

    flash("You have been logged out.")
    return redirect(url_for("main.login"))


@main.route("/dashboard")
@login_required
def dashboard():
    role_pages = {
        "student": "main.student_dashboard",
        "lecturer": "main.lecturer_dashboard",
        "admin": "main.admin_dashboard",
        "it": "main.it_dashboard"
    }

    destination = role_pages.get(current_user.role)

    if not destination:
        security_logger.warning(
            f"Invalid role detected for User ID {current_user.id}"
        )
        abort(403)

    return redirect(url_for(destination))


@main.route("/student")
@login_required
@role_required("student")
def student_dashboard():
    return render_template("dashboard.html", user=current_user)


@main.route("/lecturer")
@login_required
@role_required("lecturer")
def lecturer_dashboard():
    return render_template("dashboard.html", user=current_user)


@main.route("/admin")
@login_required
@role_required("admin")
def admin_dashboard():
    return render_template("dashboard.html", user=current_user)


@main.route("/it")
@login_required
@role_required("it")
def it_dashboard():
    return render_template("dashboard.html", user=current_user)


@main.route("/users", methods=["GET", "POST"])
@login_required
@role_required("admin")
def manage_users():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "").strip().lower()

        error = validate_user_input(name, email, password)

        if error:
            flash(error)
            return redirect(url_for("main.manage_users"))

        allowed_roles = ["student", "lecturer", "admin", "it"]

        if role not in allowed_roles:
            flash("Invalid role selected.")
            return redirect(url_for("main.manage_users"))

        existing_user = User.query.filter_by(email=email).first()

        if existing_user:
            flash("This email is already registered.")
            return redirect(url_for("main.manage_users"))

        new_user = User(
            name=name,
            email=email,
            role=role
        )

        new_user.set_password(password)

        db.session.add(new_user)
        db.session.commit()

        security_logger.info(
            f"Admin created account: User ID {new_user.id}, "
            f"Role: {new_user.role}"
        )

        flash("User account created successfully!")
        return redirect(url_for("main.manage_users"))

    users = User.query.order_by(User.id).all()

    return render_template("users.html", users=users)
