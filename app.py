from flask import Flask, render_template, request, jsonify, session
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import pyotp
import qrcode
import os
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity
)

# -----------------------------
# APP SETUP
# -----------------------------
app = Flask(__name__)

# Load config (NO secrets here)
app.config.from_pyfile("config.py")

mysql = MySQL(app)
jwt = JWTManager(app)


# -----------------------------
# HOME
# -----------------------------
@app.route("/")
def home():
    return "Auth System Running"


# -----------------------------
# REGISTER
# -----------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"]
        email = request.form["email"]
        password = generate_password_hash(request.form["password"])
        role = request.form["role"]

        secret = pyotp.random_base32()

        cur = mysql.connection.cursor()
        cur.execute(
            "INSERT INTO users(name,email,password,role,twofa_secret) VALUES(%s,%s,%s,%s,%s)",
            (name, email, password, role, secret)
        )
        mysql.connection.commit()

        # store user temporarily for next step
        session["temp_user"] = email

        return redirect(url_for("setup_2fa"))

    return render_template("register.html")




# -----------------------------
@app.route("/setup_2fa")
def setup_2fa():
    email = session.get("temp_user")

    if not email:
        return redirect(url_for("register"))

    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users WHERE email=%s", [email])
    user = cur.fetchone()

    secret = user[5]

    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(email, issuer_name="AuthSystem")

    img = qrcode.make(uri)

    if not os.path.exists("static/qr"):
        os.makedirs("static/qr")

    path = f"static/qr/{email}.png"
    img.save(path)

    return render_template("setup_2fa.html", qr="/"+path)

@app.route("/confirm_2fa", methods=["POST"])
def confirm_2fa():
    email = session.get("temp_user")
    code = request.form["code"]

    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users WHERE email=%s", [email])
    user = cur.fetchone()

    totp = pyotp.TOTP(user[5])

    if totp.verify(code):
        session.pop("temp_user", None)
        return redirect(url_for("login"))

    return "Invalid code"


# -----------------------------
# LOGIN
# -----------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM users WHERE email=%s", [email])
        user = cur.fetchone()

        if user and check_password_hash(user[3], password):
            session["pending_user"] = user[0]
            return redirect(url_for("verify_2fa"))

        return "Invalid login"

    return render_template("login.html")
# 2FA VERIFY
# -----------------------------
@app.route("/verify_2fa", methods=["GET", "POST"])
def verify_2fa():
    user_id = session.get("pending_user")

    if not user_id:
        return redirect(url_for("login"))

    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users WHERE id=%s", [user_id])
    user = cur.fetchone()

    if request.method == "POST":
        code = request.form["code"]

        totp = pyotp.TOTP(user[5])

        if totp.verify(code):

            # LOGIN SUCCESS
            session["user"] = {
                "id": user[0],
                "role": user[4],
                "email": user[2]
            }

            session.pop("pending_user", None)

            return redirect(url_for("dashboard"))

        return "Invalid 2FA code"

    return render_template("verify_2fa.html")
# -----------------------------
# FIXED ROLE DECORATOR
# -----------------------------
def role_required(required_role):
    def wrapper(fn):
        @wraps(fn)
        @jwt_required()
        def decorated(*args, **kwargs):
            user = get_jwt_identity()

            if user["role"] != required_role:
                return "Access Denied"

            return fn(*args, **kwargs)

        return decorated
    return wrapper


# -----------------------------
# DASHBOARD
# -----------------------------
@app.route("/dashboard")

def dashboard():
    user = session.get("user")

    if not user:
        return redirect(url_for("login"))

    return render_template("dashboard.html", user=user)

# -----------------------------
# ADMIN
@app.route("/api/admin")
@jwt_required()
def admin_api():
    user = get_jwt_identity()

    if user["role"] != "admin":
        return {"msg": "Access denied"}, 403

    return {"msg": "Welcome Admin Data"}
# -----------------------------

# -----------------------------
# MANAGER
# -----------------------------
@app.route("/manager")
@role_required("manager")
def manager():
    return "Manager Page"


# -----------------------------
# USER
# -----------------------------
@app.route("/user")
@role_required("user")
def user():
    return "User Page"

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))
# -----------------------------
# RUN APP
# -----------------------------
if __name__ == "__main__":
    app.run(debug=True)