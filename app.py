
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, jsonify, session
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from config import Config

import os
import joblib
import pandas as pd
import numpy as np
import live_monitoring as lm


app = Flask(__name__)
app.config.from_object(Config)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "nids_model.pkl"
)

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024


# =====================================
# HOME PAGE
# =====================================

@app.route("/")
def home():
    return render_template("home.html")


# =====================================
# USER REGISTRATION
# =====================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or not email or not password or not confirm_password:
            flash("Please fill all fields.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        connection = Config.get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("register"))

        try:
            cursor = connection.cursor()

            cursor.execute(
                "SELECT user_id FROM Users WHERE email = ?",
                (email,)
            )

            if cursor.fetchone():
                flash("This email is already registered.", "error")
                return redirect(url_for("register"))

            cursor.execute("""
                INSERT INTO Users
                (full_name, email, password_hash, role)
                VALUES (?, ?, ?, ?)
            """, (
                full_name,
                email,
                password_hash,
                "user"
            ))

            connection.commit()

            flash("Registration successful! Please login.", "success")
            return redirect(url_for("login"))

        except Exception as error:

            connection.rollback()

            print("REGISTRATION ERROR:", repr(error), flush=True)

            flash("Registration failed. Please try again.", "error")
            return redirect(url_for("register"))

        finally:
            connection.close()

    return render_template("register.html")


# =====================================
# LOGIN PAGE
# =====================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter email and password.", "error")
            return redirect(url_for("login"))

        connection = Config.get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("login"))

        try:
            cursor = connection.cursor()

            cursor.execute("""
                SELECT
                    user_id,
                    full_name,
                    email,
                    password_hash,
                    role,
                    is_active
                FROM Users
                WHERE email = ?
            """, (email,))

            user = cursor.fetchone()

            password_match = False

            if user and user[3]:
                password_match = check_password_hash(
                    user[3], password
                )

            if user and password_match:

                # Blocked account check
                if not bool(user[5]):
                    flash(
                        "Your account has been blocked by Admin.",
                        "error"
                    )
                    return redirect(url_for("login"))

                session.clear()

                session["user_id"] = user[0]
                session["full_name"] = user[1]
                session["email"] = user[2]
                session["role"] = user[4]

                # Save successful login
                cursor.execute("""
                    INSERT INTO LoginHistory (user_id)
                    VALUES (?)
                """, (user[0],))

                connection.commit()

                flash("Login successful!", "success")

                if str(user[4]).strip().lower() == "admin":
                    return redirect(url_for("admin_dashboard"))

                return redirect(url_for("user_dashboard"))

            flash("Invalid email or password.", "error")

        except Exception as error:

            connection.rollback()

            print("LOGIN ERROR:", repr(error), flush=True)

            flash("Login failed. Please try again.", "error")

        finally:
            connection.close()

        return redirect(url_for("login"))

    return render_template("login.html")


# =====================================
# USER DASHBOARD
# =====================================

@app.route("/user/dashboard")
def user_dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    connection = Config.get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("login"))

    try:
        cursor = connection.cursor()
        user_id = session["user_id"]

        cursor.execute("""
            SELECT
                COUNT(*),
                COALESCE(SUM(attack_count), 0),
                COALESCE(SUM(normal_count), 0)
            FROM ScanHistory
            WHERE user_id = ?
        """, (user_id,))

        stats = cursor.fetchone()

        return render_template(
            "user_dashboard.html",
            total_scans=stats[0],
            total_attacks=stats[1],
            total_normal=stats[2]
        )

    except Exception as error:

        print("USER DASHBOARD ERROR:", repr(error), flush=True)

        flash("Unable to load dashboard.", "error")
        return redirect(url_for("login"))

    finally:
        connection.close()


# =====================================
# ADMIN DASHBOARD
# =====================================

@app.route("/admin/dashboard")
def admin_dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "admin":
        flash("Admin access required.", "error")
        return redirect(url_for("user_dashboard"))

    connection = Config.get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("login"))

    try:
        cursor = connection.cursor()

        # Total registered users (excluding admin)
        cursor.execute("""
            SELECT COUNT(*)
            FROM Users
            WHERE LOWER(LTRIM(RTRIM(role))) = 'user'
        """)

        total_users = cursor.fetchone()[0]

        # Active users
        cursor.execute("""
            SELECT COUNT(*)
            FROM Users
            WHERE LOWER(LTRIM(RTRIM(role))) = 'user'
            AND is_active = 1
        """)

        active_users = cursor.fetchone()[0]

        # Blocked users
        cursor.execute("""
            SELECT COUNT(*)
            FROM Users
            WHERE LOWER(LTRIM(RTRIM(role))) = 'user'
            AND is_active = 0
        """)

        blocked_users = cursor.fetchone()[0]

        # Registered users list
        cursor.execute("""
            SELECT
                user_id,
                full_name,
                email,
                created_at,
                is_active
            FROM Users
            WHERE LOWER(LTRIM(RTRIM(role))) = 'user'
            ORDER BY created_at DESC
        """)

        users = cursor.fetchall()

        # Total successful logins
        cursor.execute("""
            SELECT COUNT(*)
            FROM LoginHistory
        """)

        total_logins = cursor.fetchone()[0]

        # Total scans
        cursor.execute("""
            SELECT COUNT(*)
            FROM ScanHistory
        """)

        total_scans = cursor.fetchone()[0]

        # Total detected attacks
        cursor.execute("""
            SELECT COALESCE(SUM(attack_count), 0)
            FROM ScanHistory
        """)

        total_attacks = cursor.fetchone()[0]

        return render_template(
            "admin_dashboard.html",
            total_users=total_users,
            active_users=active_users,
            blocked_users=blocked_users,
            users=users,
            total_logins=total_logins,
            total_scans=total_scans,
            total_attacks=total_attacks,
            recent_users=users
        )

    except Exception as error:

        print("ADMIN DASHBOARD ERROR:", repr(error), flush=True)

        flash("Unable to load admin dashboard.", "error")
        return redirect(url_for("login"))

    finally:
        connection.close()


# =====================================
# BLOCK / UNBLOCK USER
# =====================================

@app.route("/admin/user/<int:user_id>/toggle", methods=["POST"])
def toggle_user(user_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "admin":
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    # Admin cannot block own account
    if int(user_id) == int(session["user_id"]):
        flash("You cannot block your own account.", "error")
        return redirect(url_for("admin_dashboard"))

    action = request.form.get("action", "").strip().lower()

    if action not in ["block", "unblock"]:
        flash("Invalid action.", "error")
        return redirect(url_for("admin_dashboard"))

    connection = Config.get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT user_id
            FROM Users
            WHERE user_id = ?
            AND LOWER(LTRIM(RTRIM(role))) = 'user'
        """, (user_id,))

        target_user = cursor.fetchone()

        if target_user is None:
            flash("User not found.", "error")
            return redirect(url_for("admin_dashboard"))

        status = 0 if action == "block" else 1

        cursor.execute("""
            UPDATE Users
            SET is_active = ?
            WHERE user_id = ?
            AND LOWER(LTRIM(RTRIM(role))) = 'user'
        """, (status, user_id))

        connection.commit()

        if status == 0:
            flash("User blocked successfully.", "success")
        else:
            flash("User unblocked successfully.", "success")

    except Exception as error:

        connection.rollback()

        print("TOGGLE USER ERROR:", repr(error), flush=True)

        flash("Unable to update user status.", "error")

    finally:
        connection.close()

    return redirect(url_for("admin_dashboard"))


# =====================================
# DELETE USER
# =====================================

@app.route("/admin/user/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "admin":
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    # Admin cannot delete own account
    if int(user_id) == int(session["user_id"]):
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("admin_dashboard"))

    connection = Config.get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        cursor = connection.cursor()

        # Confirm that the selected account is a normal user
        cursor.execute("""
            SELECT user_id
            FROM Users
            WHERE user_id = ?
            AND LOWER(LTRIM(RTRIM(role))) = 'user'
        """, (user_id,))

        target_user = cursor.fetchone()

        if target_user is None:
            flash("User not found.", "error")
            return redirect(url_for("admin_dashboard"))

        # Delete detection results belonging to this user's scans
        cursor.execute("""
            DELETE FROM DetectionResults
            WHERE scan_id IN (
                SELECT scan_id
                FROM ScanHistory
                WHERE user_id = ?
            )
        """, (user_id,))

        # Delete user's scan history
        cursor.execute("""
            DELETE FROM ScanHistory
            WHERE user_id = ?
        """, (user_id,))

        # Delete user's login history
        cursor.execute("""
            DELETE FROM LoginHistory
            WHERE user_id = ?
        """, (user_id,))

        # Finally delete the user
        cursor.execute("""
            DELETE FROM Users
            WHERE user_id = ?
            AND LOWER(LTRIM(RTRIM(role))) = 'user'
        """, (user_id,))

        if cursor.rowcount == 0:
            raise Exception("User could not be deleted.")

        connection.commit()

        flash("User deleted successfully.", "success")

    except Exception as error:

        connection.rollback()

        print("DELETE USER ERROR:", repr(error), flush=True)

        flash(
            "Unable to delete user. Check whether another database "
            "table is linked to this user.",
            "error"
        )

    finally:
        connection.close()

    return redirect(url_for("admin_dashboard"))


# =====================================
# DETECTION PAGE
# =====================================

@app.route("/detection")
def detection_page():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    return render_template("detection.html")


# =====================================
# AI CSV DETECTION
# =====================================

@app.route("/detect", methods=["POST"])
def detect():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    if "dataset" not in request.files:
        flash("Please upload a CSV file.", "error")
        return redirect(url_for("detection_page"))

    file = request.files["dataset"]

    if file.filename == "":
        flash("No file selected.", "error")
        return redirect(url_for("detection_page"))

    if not file.filename.lower().endswith(".csv"):
        flash("Only CSV files are allowed.", "error")
        return redirect(url_for("detection_page"))

    if not os.path.exists(MODEL_PATH):
        flash("Trained AI model not found.", "error")
        return redirect(url_for("detection_page"))

    connection = None

    try:
        df = pd.read_csv(file)

        if df.empty:
            flash("Uploaded CSV file is empty.", "error")
            return redirect(url_for("detection_page"))

        model = joblib.load(MODEL_PATH)

        X = df.drop(
            columns=["label", "attack_cat", "id"],
            errors="ignore"
        )

        X = X.replace([np.inf, -np.inf], np.nan)

        expected_columns = list(
            model.named_steps["preprocessor"].feature_names_in_
        )

        missing_columns = [
            col for col in expected_columns
            if col not in X.columns
        ]

        if missing_columns:
            flash(
                "CSV is missing required model features: "
                + ", ".join(missing_columns[:10]),
                "error"
            )
            return redirect(url_for("detection_page"))

        X = X.reindex(columns=expected_columns)

        predictions = model.predict(X)
        probabilities = model.predict_proba(X)

        total_records = len(predictions)

        attack_count = int(np.sum(predictions == 1))
        normal_count = int(np.sum(predictions == 0))

        results = []

        for index, prediction in enumerate(predictions):

            status = "Attack" if prediction == 1 else "Normal"

            confidence = float(
                np.max(probabilities[index]) * 100
            )

            results.append({
                "record_number": index + 1,
                "status": status,
                "confidence": round(confidence, 2)
            })

        connection = Config.get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("detection_page"))

        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO ScanHistory
            (
                user_id,
                file_name,
                total_records,
                normal_count,
                attack_count
            )
            OUTPUT INSERTED.scan_id
            VALUES (?, ?, ?, ?, ?)
        """, (
            session["user_id"],
            secure_filename(file.filename),
            total_records,
            normal_count,
            attack_count
        ))

        scan_id = cursor.fetchone()[0]

        for result in results:

            cursor.execute("""
                INSERT INTO DetectionResults
                (
                    scan_id,
                    record_number,
                    detection_status,
                    confidence
                )
                VALUES (?, ?, ?, ?)
            """, (
                scan_id,
                result["record_number"],
                result["status"],
                result["confidence"]
            ))

        connection.commit()

        return render_template(
            "detection_results.html",
            file_name=secure_filename(file.filename),
            scan_id=scan_id,
            total_records=total_records,
            normal_count=normal_count,
            attack_count=attack_count,
            results=results
        )

    except Exception as error:

        if connection is not None:
            connection.rollback()

        print("DETECTION ERROR:", repr(error), flush=True)

        flash(
            "Detection failed. Please check the CSV file and model.",
            "error"
        )

        return redirect(url_for("detection_page"))

    finally:

        if connection is not None:
            connection.close()


# =====================================
# SCAN HISTORY
# =====================================

@app.route("/scan-history")
def scan_history():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    connection = None

    try:
        connection = Config.get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("user_dashboard"))

        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                scan_id,
                file_name,
                total_records,
                normal_count,
                attack_count,
                scan_date
            FROM ScanHistory
            WHERE user_id = ?
            ORDER BY scan_date DESC
        """, (session["user_id"],))

        rows = cursor.fetchall()

        scans = []

        for row in rows:
            scans.append({
                "scan_id": row[0],
                "file_name": row[1],
                "total_records": row[2],
                "normal_count": row[3],
                "attack_count": row[4],
                "scan_date": row[5]
            })

        return render_template(
            "scan_history.html",
            scans=scans
        )

    except Exception as error:

        print("SCAN HISTORY ERROR:", repr(error), flush=True)

        flash("Unable to load scan history.", "error")
        return redirect(url_for("user_dashboard"))

    finally:
        if connection is not None:
            connection.close()


# =====================================
# DELETE SCAN HISTORY
# =====================================

@app.route("/scan-history/<int:scan_id>/delete", methods=["POST"])
def delete_scan(scan_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    connection = None

    try:
        connection = Config.get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("scan_history"))

        cursor = connection.cursor()

        cursor.execute("""
            SELECT scan_id
            FROM ScanHistory
            WHERE scan_id = ? AND user_id = ?
        """, (scan_id, session["user_id"]))

        scan = cursor.fetchone()

        if scan is None:
            flash("Scan record not found.", "error")
            return redirect(url_for("scan_history"))

        cursor.execute("""
            DELETE FROM DetectionResults
            WHERE scan_id = ?
        """, (scan_id,))

        cursor.execute("""
            DELETE FROM ScanHistory
            WHERE scan_id = ? AND user_id = ?
        """, (scan_id, session["user_id"]))

        connection.commit()

        flash("Scan history deleted successfully.", "success")

    except Exception as error:

        if connection is not None:
            connection.rollback()

        print("DELETE SCAN ERROR:", repr(error), flush=True)

        flash("Unable to delete scan history.", "error")

    finally:
        if connection is not None:
            connection.close()

    return redirect(url_for("scan_history"))


# =====================================
# VIEW PREVIOUS SCAN RESULTS
# =====================================

@app.route("/scan-history/<int:scan_id>")
def view_scan_results(scan_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    connection = None

    try:
        connection = Config.get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("scan_history"))

        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                scan_id,
                file_name,
                total_records,
                normal_count,
                attack_count
            FROM ScanHistory
            WHERE scan_id = ? AND user_id = ?
        """, (scan_id, session["user_id"]))

        scan = cursor.fetchone()

        if scan is None:
            flash("Scan record not found.", "error")
            return redirect(url_for("scan_history"))

        cursor.execute("""
            SELECT
                record_number,
                detection_status,
                confidence
            FROM DetectionResults
            WHERE scan_id = ?
            ORDER BY record_number
        """, (scan_id,))

        rows = cursor.fetchall()

        results = [{
            "record_number": row[0],
            "status": row[1],
            "confidence": row[2]
        } for row in rows]

        return render_template(
            "detection_results.html",
            file_name=scan[1],
            scan_id=scan[0],
            total_records=scan[2],
            normal_count=scan[3],
            attack_count=scan[4],
            results=results
        )

    except Exception as error:

        print("VIEW SCAN RESULTS ERROR:", repr(error), flush=True)

        flash("Unable to load scan results.", "error")
        return redirect(url_for("scan_history"))

    finally:
        if connection is not None:
            connection.close()


# =====================================
# SECURITY REPORTS
# =====================================

@app.route("/reports")
def reports_page():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    connection = Config.get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("user_dashboard"))

    try:
        cursor = connection.cursor()
        user_id = session["user_id"]

        cursor.execute("""
            SELECT
                COUNT(*),
                COALESCE(SUM(total_records), 0),
                COALESCE(SUM(attack_count), 0),
                COALESCE(SUM(normal_count), 0)
            FROM ScanHistory
            WHERE user_id = ?
        """, (user_id,))

        stats = cursor.fetchone()

        cursor.execute("""
            SELECT
                scan_id,
                file_name,
                total_records,
                normal_count,
                attack_count,
                scan_date
            FROM ScanHistory
            WHERE user_id = ?
            ORDER BY scan_date DESC
        """, (user_id,))

        rows = cursor.fetchall()

        reports = [{
            "scan_id": row[0],
            "file_name": row[1],
            "total_records": row[2],
            "normal_count": row[3],
            "attack_count": row[4],
            "scan_date": row[5]
        } for row in rows]

        return render_template(
            "reports.html",
            total_scans=stats[0],
            total_records=stats[1],
            total_attacks=stats[2],
            total_normal=stats[3],
            reports=reports
        )

    except Exception as error:

        print("REPORTS ERROR:", repr(error), flush=True)

        flash("Unable to load security reports.", "error")
        return redirect(url_for("user_dashboard"))

    finally:
        connection.close()


# =====================================
# LIVE MONITORING PAGE
# =====================================

@app.route("/live-monitoring")
def live_monitoring_page():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if str(session.get("role", "")).strip().lower() != "user":
        return redirect(url_for("login"))

    return render_template("live_monitoring.html")


# =====================================
# START LIVE MONITORING API
# =====================================

@app.route("/api/live/start", methods=["POST"])
def start_live_monitoring():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    if str(session.get("role", "")).strip().lower() != "user":
        return jsonify({
            "success": False,
            "message": "Unauthorized access."
        }), 403

    try:
        success, message = lm.start_monitoring()

        return jsonify({
            "success": success,
            "message": message,
            "status": lm.get_status()
        })

    except Exception as error:

        print("START MONITORING ERROR:", repr(error), flush=True)

        return jsonify({
            "success": False,
            "message": str(error)
        }), 500


# =====================================
# STOP LIVE MONITORING API
# =====================================

@app.route("/api/live/stop", methods=["POST"])
def stop_live_monitoring():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    if str(session.get("role", "")).strip().lower() != "user":
        return jsonify({
            "success": False,
            "message": "Unauthorized access."
        }), 403

    try:
        success, message = lm.stop_monitoring()

        return jsonify({
            "success": success,
            "message": message
        })

    except Exception as error:

        print("STOP MONITORING ERROR:", repr(error), flush=True)

        return jsonify({
            "success": False,
            "message": str(error)
        }), 500


# =====================================
# LIVE MONITORING STATUS API
# =====================================

@app.route("/api/live/status")
def live_monitoring_status():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    if str(session.get("role", "")).strip().lower() != "user":
        return jsonify({
            "success": False,
            "message": "Unauthorized access."
        }), 403

    try:
        return jsonify(lm.get_status())

    except Exception as error:

        print("MONITORING STATUS ERROR:", repr(error), flush=True)

        return jsonify({
            "success": False,
            "message": str(error)
        }), 500


# =====================================
# LOGOUT
# =====================================

@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out successfully.", "success")

    return redirect(url_for("login"))


# =====================================
# RUN APPLICATION
# =====================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False
    )
