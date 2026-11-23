
from getpass import getpass

from app import create_app
from app.models import db, User

app = create_app()

with app.app_context():
    print("Create your first Classora admin account")

    name = input("Admin name: ").strip()
    email = input("Admin email: ").strip().lower()
    password = getpass("Password: ")
    confirm_password = getpass("Confirm password: ")

    if not name or not email or not password:
        print("All fields are required.")

    elif len(password) < 8:
        print("Password must be at least 8 characters.")

    elif password != confirm_password:
        print("Passwords do not match.")

    elif User.query.filter_by(email=email).first():
        print("An account with this email already exists.")

    else:
        admin = User(
            name=name,
            email=email,
            role="admin"
        )

        admin.set_password(password)

        db.session.add(admin)
        db.session.commit()

        print("Admin account created successfully!")
