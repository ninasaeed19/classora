
import os
import re
import uuid
from functools import wraps

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    abort,
    session,
    current_app,
    send_from_directory
)

from flask_login import (
    login_user,
    logout_user,
    login_required,
    current_user
)

from werkzeug.utils import secure_filename

from app.models import db, User, Course, Enrolment, Material
from app.extensions import limiter
from app.security_logger import security_logger
from app.hardening import login_attempt, valid_upload


main = Blueprint("main", __name__)


ALLOWED_EXTENSIONS = {"pdf", "pptx", "docx"}


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def validate_user_input(name, email, password):
    if not name or not email or not password:
        return "Please fill in all fields."

    if len(name) > 100:
        return "Name must be less than 100 characters."

    if len(email) > 120:
        return "Email must be less than 120 characters."

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return "Please enter a valid email address."

    if len(password) < 12:
        return "Password must be at least 12 characters."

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

        if user and login_attempt(user.id) and len(password) <= 128 and user.check_password(password) and login_attempt(user.id, True):
            from app.mfa import start, required, record
            if required(user) or record(user.id):
                return start(user)
            session.clear()
            session.permanent = True

            security_logger.info(
                f"Successful login: User ID {user.id}"
            )

            login_user(user)
            flash("Welcome back!")
            return redirect(url_for("main.dashboard"))

        if user:
            login_attempt(user.id, False)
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
    assigned_courses = (
        Course.query
        .join(Enrolment, Enrolment.course_id == Course.id)
        .filter(Enrolment.student_id == current_user.id)
        .order_by(Course.code)
        .all()
    )

    return render_template(
        "student_dashboard.html",
        assigned_courses=assigned_courses
    )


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

        new_user = User(name=name, email=email, role=role)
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


# Course management

@main.route("/courses", methods=["GET", "POST"])
@login_required
@role_required("admin", "lecturer")
def manage_courses():
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        if not code or not title:
            flash("Course code and title are required.")
            return redirect(url_for("main.manage_courses"))

        if len(code) > 30 or len(title) > 150:
            flash("Course code or title is too long.")
            return redirect(url_for("main.manage_courses"))

        existing_course = Course.query.filter_by(code=code).first()

        if existing_course:
            flash("A course with this code already exists.")
            return redirect(url_for("main.manage_courses"))

        if current_user.role == "lecturer":
            lecturer_id = current_user.id
        else:
            lecturer_id = request.form.get("lecturer_id", type=int)
            lecturer = db.session.get(User, lecturer_id) if lecturer_id else None

            if not lecturer or lecturer.role != "lecturer":
                flash("Please select a valid lecturer.")
                return redirect(url_for("main.manage_courses"))

        course = Course(
            code=code,
            title=title,
            description=description,
            lecturer_id=lecturer_id
        )

        db.session.add(course)
        db.session.commit()

        security_logger.info(
            f"User ID {current_user.id} created Course ID {course.id}"
        )

        flash("Course created successfully!")
        return redirect(url_for("main.manage_courses"))

    if current_user.role == "admin":
        courses = Course.query.order_by(Course.id.desc()).all()
        lecturers = User.query.filter_by(role="lecturer").order_by(User.name).all()
    else:
        courses = Course.query.filter_by(
            lecturer_id=current_user.id
        ).order_by(Course.id.desc()).all()
        lecturers = []

    return render_template(
        "courses.html",
        courses=courses,
        lecturers=lecturers,
        user=current_user
    )


@main.route("/courses/<int:course_id>/edit", methods=["GET", "POST"])
@login_required
@role_required("admin", "lecturer")
def edit_course(course_id):
    course = db.session.get(Course, course_id)

    if not course:
        abort(404)

    if current_user.role == "lecturer" and course.lecturer_id != current_user.id:
        security_logger.warning(
            f"User ID {current_user.id} attempted to edit another lecturer's course"
        )
        abort(403)

    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        if not code or not title:
            flash("Course code and title are required.")
            return redirect(url_for("main.edit_course", course_id=course.id))

        if len(code) > 30 or len(title) > 150:
            flash("Course code or title is too long.")
            return redirect(url_for("main.edit_course", course_id=course.id))

        existing_course = Course.query.filter(
            Course.code == code,
            Course.id != course.id
        ).first()

        if existing_course:
            flash("Another course already uses this code.")
            return redirect(url_for("main.edit_course", course_id=course.id))

        course.code = code
        course.title = title
        course.description = description

        if current_user.role == "admin":
            lecturer_id = request.form.get("lecturer_id", type=int)
            lecturer = db.session.get(User, lecturer_id) if lecturer_id else None

            if not lecturer or lecturer.role != "lecturer":
                flash("Please select a valid lecturer.")
                return redirect(url_for("main.edit_course", course_id=course.id))

            course.lecturer_id = lecturer.id

        db.session.commit()

        security_logger.info(
            f"User ID {current_user.id} edited Course ID {course.id}"
        )

        flash("Course updated successfully!")
        return redirect(url_for("main.manage_courses"))

    lecturers = []

    if current_user.role == "admin":
        lecturers = User.query.filter_by(role="lecturer").order_by(User.name).all()

    return render_template(
        "edit_course.html",
        course=course,
        lecturers=lecturers
    )


@main.route("/my-courses")
@login_required
@role_required("lecturer")
def lecturer_courses():
    return redirect(url_for("main.manage_courses"))


# Student course assignment

@main.route("/courses/<int:course_id>/students", methods=["GET", "POST"])
@login_required
@role_required("admin", "lecturer")
def manage_course_students(course_id):
    course = Course.query.get_or_404(course_id)

    if current_user.role == "lecturer" and course.lecturer_id != current_user.id:
        abort(403)

    if request.method == "POST":
        action = request.form.get("action")
        student_id = request.form.get("student_id", type=int)

        student = User.query.filter_by(
            id=student_id,
            role="student"
        ).first()

        if not student:
            flash("Please select a valid student.")
            return redirect(url_for(
                "main.manage_course_students",
                course_id=course.id
            ))

        assignment = Enrolment.query.filter_by(
            student_id=student.id,
            course_id=course.id
        ).first()

        if action == "assign":
            if assignment:
                flash("This student is already assigned to this course.")
            else:
                db.session.add(
                    Enrolment(
                        student_id=student.id,
                        course_id=course.id
                    )
                )
                db.session.commit()
                flash("Student assigned successfully.")

        elif action == "remove":
            if assignment:
                db.session.delete(assignment)
                db.session.commit()
                flash("Student removed from the course.")

        return redirect(url_for(
            "main.manage_course_students",
            course_id=course.id
        ))

    students = User.query.filter_by(role="student").order_by(User.name).all()

    assigned_ids = {
        enrolment.student_id
        for enrolment in Enrolment.query.filter_by(course_id=course.id).all()
    }

    return render_template(
        "manage_course_students.html",
        course=course,
        students=students,
        assigned_ids=assigned_ids
    )


# Course materials

@main.route("/courses/<int:course_id>/materials", methods=["GET", "POST"])
@login_required
@role_required("admin", "lecturer")
def manage_course_materials(course_id):
    course = Course.query.get_or_404(course_id)

    if current_user.role == "lecturer" and course.lecturer_id != current_user.id:
        abort(403)

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        uploaded_file = request.files.get("file")

        if not title or len(title) > 150:
            flash("Please enter a valid material title.")
            return redirect(url_for(
                "main.manage_course_materials",
                course_id=course.id
            ))

        if not uploaded_file or not uploaded_file.filename:
            flash("Please select a file to upload.")
            return redirect(url_for(
                "main.manage_course_materials",
                course_id=course.id
            ))

        original_filename = secure_filename(uploaded_file.filename)

        if not original_filename or not allowed_file(original_filename) or not valid_upload(uploaded_file, original_filename):
            flash("Choose a valid PDF, DOCX or PPTX file.")
            return redirect(url_for(
                "main.manage_course_materials",
                course_id=course.id
            ))

        extension = original_filename.rsplit(".", 1)[1].lower()
        stored_filename = f"{uuid.uuid4().hex}.{extension}"

        upload_folder = os.path.join(
            current_app.instance_path,
            "uploads"
        )
        os.makedirs(upload_folder, exist_ok=True)

        uploaded_file.save(
            os.path.join(upload_folder, stored_filename)
        )

        material = Material(
            title=title,
            description=description,
            file_name=original_filename,
            file_path=stored_filename,
            course_id=course.id,
            uploaded_by=current_user.id
        )

        db.session.add(material)
        db.session.commit()

        security_logger.info(
            f"User ID {current_user.id} uploaded material "
            f"for Course ID {course.id}"
        )

        flash("Course material uploaded successfully.")
        return redirect(url_for(
            "main.manage_course_materials",
            course_id=course.id
        ))

    materials = (
        Material.query
        .filter_by(course_id=course.id)
        .order_by(Material.uploaded_at.desc())
        .all()
    )

    return render_template(
        "course_materials.html",
        course=course,
        materials=materials
    )


@main.route("/materials/<int:material_id>/download")
@login_required
def download_material(material_id):
    material = Material.query.get_or_404(material_id)
    course = Course.query.get_or_404(material.course_id)

    if current_user.role == "lecturer":
        if course.lecturer_id != current_user.id:
            abort(403)

    elif current_user.role == "student":
        assignment = Enrolment.query.filter_by(
            student_id=current_user.id,
            course_id=course.id
        ).first()

        if not assignment:
            abort(403)

    elif current_user.role != "admin":
        abort(403)

    upload_folder = os.path.join(
        current_app.instance_path,
        "uploads"
    )

    return send_from_directory(
        upload_folder,
        material.file_path,
        as_attachment=True,
        download_name=material.file_name
    )

# Learning and assessment pages
from datetime import datetime
import math
from app.models import Assignment, Submission, Grade


def check_course(course, staff=False):
    if current_user.role == 'admin':
        return
    if current_user.role == 'lecturer' and course.lecturer_id == current_user.id:
        return
    if not staff and current_user.role == 'student' and Enrolment.query.filter_by(course_id=course.id, student_id=current_user.id).first():
        return
    abort(403)


@main.route('/courses/<int:course_id>/view')
@login_required
def course_view(course_id):
    course = Course.query.get_or_404(course_id)
    check_course(course)
    return render_template('course_view.html', course=course)


@main.route('/courses/<int:course_id>/assignments', methods=['GET', 'POST'])
@login_required
def assignments(course_id):
    course = Course.query.get_or_404(course_id)
    check_course(course, staff=request.method == 'POST')
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        try:
            maximum = float(request.form.get('max_grade', '100'))
            due = datetime.fromisoformat(request.form['due_date']) if request.form.get('due_date') else None
            if not title or len(title)>150 or not math.isfinite(maximum) or maximum <= 0 or (due and due.tzinfo):
                raise ValueError()
        except (ValueError, OverflowError):
            flash('Enter a valid title, deadline and maximum grade.')
        else:
            db.session.add(Assignment(title=title, description=request.form.get('description',''), due_date=due, max_grade=maximum, course_id=course.id, created_by=current_user.id))
            db.session.commit()
            flash('Assignment created.')
        return redirect(url_for('main.assignments', course_id=course.id))
    return render_template('assignments.html', course=course)


@main.route('/assignments/<int:assignment_id>', methods=['GET','POST'])
@login_required
def assignment_view(assignment_id):
    assignment = Assignment.query.get_or_404(assignment_id)
    check_course(assignment.course)
    student = current_user.role == 'student'
    submission = Submission.query.filter_by(assignment_id=assignment.id, student_id=current_user.id).first() if student else None
    if request.method == 'POST':
        if not student:
            abort(403)
        file = request.files.get('file')
        name = secure_filename(file.filename or '') if file else ''
        if submission or (assignment.due_date and datetime.now() > assignment.due_date):
            flash('Submission is already recorded or the deadline has passed.')
        elif not name or not allowed_file(name) or not valid_upload(file, name):
            flash('Choose a valid PDF, DOCX or PPTX file.')
        else:
            folder = os.path.join(current_app.instance_path, 'submissions')
            os.makedirs(folder, exist_ok=True)
            stored = uuid.uuid4().hex + '.' + name.rsplit('.',1)[1].lower()
            file.save(os.path.join(folder, stored))
            try:
                db.session.add(Submission(assignment_id=assignment.id, student_id=current_user.id, file_name=name, file_path=stored))
                db.session.commit()
            except Exception:
                db.session.rollback()
                os.remove(os.path.join(folder, stored))
                raise
            security_logger.info('Assignment submitted: user=%s assignment=%s', current_user.id, assignment.id)
            flash('Assignment submitted.')
        return redirect(url_for('main.assignment_view', assignment_id=assignment.id))
    return render_template('assignment_view.html', assignment=assignment, submission=submission, student=student)


@main.route('/submissions/<int:submission_id>/download')
@login_required
def download_submission(submission_id):
    s = Submission.query.get_or_404(submission_id)
    check_course(s.assignment.course)
    if current_user.role == 'student' and s.student_id != current_user.id:
        abort(403)
    return send_from_directory(os.path.join(current_app.instance_path,'submissions'), s.file_path, as_attachment=True, download_name=s.file_name)


@main.route('/submissions/<int:submission_id>/grade', methods=['POST'])
@login_required
def grade_submission(submission_id):
    s = Submission.query.get_or_404(submission_id)
    check_course(s.assignment.course, staff=True)
    try:
        score = float(request.form.get('score',''))
        if not math.isfinite(score) or not 0 <= score <= s.assignment.max_grade:
            raise ValueError()
    except ValueError:
        flash('Enter a score within the allowed range.')
    else:
        grade = s.grade or Grade(submission_id=s.id)
        grade.score = score
        grade.feedback = request.form.get('feedback','')
        grade.grader_id = current_user.id
        grade.graded_at = datetime.utcnow()
        db.session.add(grade)
        db.session.commit()
        security_logger.info('Grade updated: user=%s submission=%s', current_user.id, s.id)
        flash('Grade saved.')
    return redirect(url_for('main.assignment_view', assignment_id=s.assignment_id))


@main.route('/grades')
@login_required
@role_required('student')
def student_grades():
    submissions = Submission.query.join(Assignment).join(Enrolment, Enrolment.course_id == Assignment.course_id).filter(Submission.student_id == current_user.id, Enrolment.student_id == current_user.id).all()
    return render_template('student_grades.html', submissions=submissions)


@main.route('/it/overview')
@login_required
@role_required('it')
def it_overview():
    counts = {role: User.query.filter_by(role=role).count() for role in ('student','lecturer','admin','it')}
    return render_template('it_overview.html', counts=counts, course_count=Course.query.count())

@main.route('/my-assignments')
@login_required
def all_assignments():
    if current_user.role == 'student':
        courses = Course.query.join(Enrolment).filter(Enrolment.student_id == current_user.id).all()
    elif current_user.role == 'lecturer':
        courses = Course.query.filter_by(lecturer_id=current_user.id).all()
    elif current_user.role == 'admin':
        courses = Course.query.all()
    else:
        abort(403)
    return render_template('all_assignments.html', courses=courses)

@main.route('/assignments/<int:assignment_id>/edit', methods=['GET','POST'])
@login_required
def edit_assignment(assignment_id):
    a = Assignment.query.get_or_404(assignment_id)
    check_course(a.course, staff=True)
    if request.method == 'POST':
        title = request.form.get('title','').strip()
        try:
            due = datetime.fromisoformat(request.form['due_date']) if request.form.get('due_date') else None
            if not title or len(title)>150 or (due and due.tzinfo):
                raise ValueError()
        except ValueError:
            flash('Enter a valid title and deadline.')
        else:
            a.title = title
            a.description = request.form.get('description','')
            a.due_date = due
            db.session.commit()
            flash('Assignment updated.')
            return redirect(url_for('main.assignment_view', assignment_id=a.id))
    return render_template('edit_assignment.html', a=a)

from app.mfa import register_routes
register_routes(main)
