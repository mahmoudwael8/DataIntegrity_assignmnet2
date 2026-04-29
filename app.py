from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity,
    get_jwt  # Required for claims
)
import pyotp
import qrcode
import os

app = Flask(__name__)
app.config.from_pyfile("config.py")

mysql = MySQL(app)
jwt = JWTManager(app)

@app.route("/")
def home():
    return "Auth System Running"

# --- REGISTER & 2FA SETUP ---
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, email, role = request.form["name"], request.form["email"], request.form["role"]
        password = generate_password_hash(request.form["password"])
        secret = pyotp.random_base32()

        cur = mysql.connection.cursor()
        cur.execute("INSERT INTO users(name,email,password,role,twofa_secret) VALUES(%s,%s,%s,%s,%s)",
                    (name, email, password, role, secret))
        mysql.connection.commit()
        session["temp_user"] = email
        return redirect(url_for("setup_2fa"))
    return render_template("register.html")

@app.route("/setup_2fa")
def setup_2fa():
    email = session.get("temp_user")
    if not email: return redirect(url_for("register"))

    cur = mysql.connection.cursor()
    cur.execute("SELECT twofa_secret FROM users WHERE email=%s", [email])
    secret = cur.fetchone()[0]

    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(email, issuer_name="AuthSystem")
    
    if not os.path.exists("static/qr"): os.makedirs("static/qr")
    path = f"static/qr/{email}.png"
    qrcode.make(uri).save(path)

    return render_template("setup_2fa.html", qr="/"+path)

@app.route("/confirm_2fa", methods=["POST"])
def confirm_2fa():
    email = session.get("temp_user")
    cur = mysql.connection.cursor()
    cur.execute("SELECT twofa_secret FROM users WHERE email=%s", [email])
    user_secret = cur.fetchone()[0]
    
    if pyotp.TOTP(user_secret).verify(request.form["code"]):
        session.pop("temp_user", None)
        return redirect(url_for("login"))
    return "Invalid code"

# --- LOGIN & JWT ISSUANCE ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email, password = request.form["email"], request.form["password"]
        cur = mysql.connection.cursor()
        cur.execute("SELECT id, password FROM users WHERE email=%s", [email])
        user = cur.fetchone()

        if user and check_password_hash(user[1], password):
            session["pending_user"] = user[0]
            return redirect(url_for("verify_2fa"))
        return "Invalid login"
    return render_template("login.html")

@app.route("/verify_2fa", methods=["GET", "POST"])
def verify_2fa():
    user_id = session.get("pending_user")
    if not user_id: return redirect(url_for("login"))

    if request.method == "POST":
        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM users WHERE id=%s", [user_id])
        user = cur.fetchone()

        if pyotp.TOTP(user[5]).verify(request.form["code"]):
            session["user"] = {"id": user[0], "role": user[4], "email": user[2]}
            session.pop("pending_user", None)

            # FIX: Ensure identity is a string to avoid "Subject must be a string"
            token = create_access_token(
                identity=str(user[0]), 
                additional_claims={"role": user[4]}
            )
            # Pass token to template so JS can save it
            return render_template("dashboard.html", user=session["user"], token=token)

        return "Invalid 2FA code"
    return render_template("verify_2fa.html")

@jwt.unauthorized_loader
def missing_token_callback(callback):
    return jsonify("Access Denied"), 401

# --- PROTECTED API ENDPOINTS ---
from flask import request, render_template, jsonify
from flask_jwt_extended import jwt_required, get_jwt

@app.route("/admin")
@jwt_required()
def admin():
    claims = get_jwt()

    # 🔐 check role
    if claims.get("role") != "admin":
        return "Access Denied", 403

    user_type = request.args.get("type")  # users / managers

    # 🟢 لو فيه type → رجّع JSON
    if user_type:
        cur = mysql.connection.cursor()

        if user_type == "users":
            cur.execute("SELECT id, name, email FROM users WHERE role='user'")
            data = cur.fetchall()

        elif user_type == "managers":
            cur.execute("SELECT id, name, email FROM users WHERE role='manager'")
            data = cur.fetchall()

        else:
            data = []

        return jsonify(data)

    # 🟢 لو مفيش type → افتح الصفحة
    return render_template("admin.html")



from flask import request, render_template, jsonify
from flask_jwt_extended import jwt_required, get_jwt

@app.route("/manager")
@jwt_required()
def manager():
    claims = get_jwt()

    # 🔐 check role
    if claims.get("role") != "manager":
        return "Access Denied", 403

    user_type = request.args.get("type")  # users

    # 🟢 لو فيه type → رجّع JSON
    if user_type:

        cur = mysql.connection.cursor()

        if user_type == "users":
            cur.execute("SELECT id, name, email FROM users WHERE role='user'")
            data = cur.fetchall()

        else:
            data = []

        return jsonify(data)

    # 🟢 لو مفيش type → افتح صفحة manager
    return render_template("manager.html")


@app.route("/dashboard")
def dashboard():
    user = session.get("user")
    if not user: return redirect(url_for("login"))
    return render_template("dashboard.html", user=user, token=None)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)