from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db_connection

app = Flask(__name__)
# Secret key is used by Flask to encrypt session cookies in the browser
app.secret_key = "super_secret_cybersecurity_project_key"


# Helper Function: Record every security event in the database
def log_activity(username, action, status):
    ip_address = request.remote_addr  # Gets user's IP (e.g., 127.0.0.1)
    conn = get_db_connection()
    cursor = conn.cursor()
    # Parameterized query (%s) prevents SQL Injection
    query = "INSERT INTO login_logs (username, action, status, ip_address) VALUES (%s, %s, %s, %s)"
    cursor.execute(query, (username, action, status, ip_address))
    conn.commit()
    cursor.close()
    conn.close()


# Root route redirects to login page
@app.route("/")
def home():
    return redirect(url_for("login"))


# 1. REGISTER PAGE
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Basic Input Validation
        if not username or not email or not password or not confirm_password:
            flash("All fields are required!", "danger")
            return redirect(url_for("register"))

        if len(password) < 6:
            flash("Password must be at least 6 characters long!", "danger")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match!", "danger")
            return redirect(url_for("register"))

        # Hash the password using Werkzeug before saving
        password_hash = generate_password_hash(password)

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Check if username or email already exists
        cursor.execute(
            "SELECT * FROM users WHERE username = %s OR email = %s",
            (username, email),
        )
        existing_user = cursor.fetchone()

        if existing_user:
            flash("Username or Email already exists!", "danger")
            cursor.close()
            conn.close()
            return redirect(url_for("register"))

        # Insert new user (Default role is 'user')
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (%s, %s, %s, %s)",
            (username, email, password_hash, "user"),
        )
        conn.commit()
        cursor.close()
        conn.close()

        log_activity(username, "User Registration", "Success")
        flash("Registration successful! Please login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


# 2. LOGIN PAGE
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter both username and password.", "danger")
            return redirect(url_for("login"))

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Fetch user using parameterized query
        cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
        user = cursor.fetchone()

        # Case 1: Username does not exist
        if not user:
            log_activity(username, "Login Attempt (Unknown User)", "Failed")
            flash("Invalid username or password!", "danger")
            cursor.close()
            conn.close()
            return redirect(url_for("login"))

        # Case 2: Check if account is already locked
        if user["is_locked"]:
            log_activity(username, "Locked Account Login Attempt", "Blocked")
            flash("Account is LOCKED due to 3 failed login attempts! Contact Admin.", "danger")
            cursor.close()
            conn.close()
            return redirect(url_for("login"))

        # Case 3: Verify hashed password
        if check_password_hash(user["password_hash"], password):
            # Password is correct -> Reset failed_attempts to 0
            cursor.execute(
                "UPDATE users SET failed_attempts = 0 WHERE id = %s",
                (user["id"],),
            )
            conn.commit()
            cursor.close()
            conn.close()

            # Create secure user session
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            log_activity(username, "Successful Login", "Success")

            if user["role"] == "admin":
                return redirect(url_for("admin"))
            return redirect(url_for("dashboard"))

        else:
            # Case 4: Wrong password -> Increase failed attempt counter
            new_attempts = user["failed_attempts"] + 1

            if new_attempts >= 3:
                # Lock account on 3rd failed attempt
                cursor.execute(
                    "UPDATE users SET failed_attempts = %s, is_locked = TRUE WHERE id = %s",
                    (new_attempts, user["id"]),
                )
                conn.commit()
                log_activity(username, "Account Locked (3 Failed Attempts)", "Locked")
                flash("Wrong password! 3 failed attempts reached. Your account is now LOCKED.", "danger")
            else:
                cursor.execute(
                    "UPDATE users SET failed_attempts = %s WHERE id = %s",
                    (new_attempts, user["id"]),
                )
                conn.commit()
                remaining = 3 - new_attempts
                log_activity(username, f"Failed Login (Attempt {new_attempts}/3)", "Failed")
                flash(f"Invalid password! Warning: {remaining} attempt(s) left before lock.", "danger")

            cursor.close()
            conn.close()
            return redirect(url_for("login"))

    return render_template("login.html")


# 3. USER DASHBOARD
@app.route("/dashboard")
def dashboard():
    # Authentication Check: Must be logged in
    if "user_id" not in session:
        flash("Please login first to access the dashboard.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Fetch recent 10 logs for the logged-in user
    cursor.execute(
        "SELECT * FROM login_logs WHERE username = %s ORDER BY created_at DESC LIMIT 10",
        (session["username"],),
    )
    user_logs = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template(
        "dashboard.html",
        username=session["username"],
        role=session["role"],
        logs=user_logs,
    )


# 4. ADMIN DASHBOARD
@app.route("/admin")
def admin():
    # Authentication Check
    if "user_id" not in session:
        flash("Please login first!", "danger")
        return redirect(url_for("login"))

    # Authorization Check (Role-Based Access Control)
    if session.get("role") != "admin":
        log_activity(session["username"], "Unauthorized Admin Page Access", "Denied")
        flash("Access Denied! Only administrators can view the Admin page.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Metric 1: Total Users
    cursor.execute("SELECT COUNT(*) AS total FROM users")
    total_users = cursor.fetchone()["total"]

    # Metric 2: Failed Login Attempts (Total recorded failed events)
    cursor.execute("SELECT COUNT(*) AS failed FROM login_logs WHERE status IN ('Failed', 'Locked', 'Blocked')")
    failed_attempts = cursor.fetchone()["failed"]

    # Metric 3: Total Locked Accounts
    cursor.execute("SELECT COUNT(*) AS locked FROM users WHERE is_locked = TRUE")
    locked_accounts = cursor.fetchone()["locked"]

    # Recent Security Logs (Latest 25 events)
    cursor.execute("SELECT * FROM login_logs ORDER BY created_at DESC LIMIT 25")
    security_logs = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template(
        "admin.html",
        total_users=total_users,
        failed_attempts=failed_attempts,
        locked_accounts=locked_accounts,
        security_logs=security_logs,
    )


# 5. LOGOUT ACTION
@app.route("/logout")
def logout():
    if "username" in session:
        log_activity(session["username"], "Logout", "Success")
        session.clear()  # Destroys the session token
        flash("You have been logged out securely.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
