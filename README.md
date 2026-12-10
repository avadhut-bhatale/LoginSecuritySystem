# Login Security System

A beginner-friendly cybersecurity web application built with Python (Flask) and MySQL to demonstrate secure authentication, brute-force protection, password hashing, role-based access control, and security auditing.

## Features
- **Password Hashing:** Uses Werkzeug salted cryptographic hashing (`generate_password_hash`).
- **Brute-Force Protection:** Tracks consecutive failed login attempts and locks the account after 3 failed tries.
- **Security Audit Logs:** Records every login, registration, logout, lockout, and unauthorized access attempt along with the user's IP address (`127.0.0.1`).
- **Role-Based Access Control (RBAC):** Protects the `/admin` dashboard from standard users.
- **SQL Injection Prevention:** Uses parameterized SQL queries (`%s`).

## Tech Stack
- **Backend:** Python, Flask
- **Database:** MySQL
- **Frontend:** HTML, CSS, JavaScript

## Setup Instructions
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run `database.sql` in MySQL Workbench to create the `login_security` database and tables.
3. Update your MySQL password inside `database.py`.
4. Run the application:
   ```bash
   python app.py
   ```
5. Access the app at `http://127.0.0.1:5000`.
