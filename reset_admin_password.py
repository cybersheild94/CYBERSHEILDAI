"""
Safely reset an existing Cyber Shield AI administrator password.

Place this file in the Cyber_Shield_AI_Advanced project root, next to app.py.
Run it with:
    .\.venv\Scripts\python.exe reset_admin_password.py

This updates only the selected admin password hash. It does not delete users,
scan history, the database, or the model.
"""
from pathlib import Path
import sqlite3
from getpass import getpass

from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "cyber_shield.db"


def main():
    if not DB_PATH.exists():
        print(f"Database not found: {DB_PATH}")
        print("Start the app once to initialise the database, then run this helper.")
        return

    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row

    try:
        admins = con.execute(
            "SELECT id, username FROM users WHERE role='admin' ORDER BY id"
        ).fetchall()

        if not admins:
            print("No administrator account was found in the users table.")
            print("Check that you are running this script from the correct project folder.")
            return

        print("Administrator accounts found:")
        for row in admins:
            print(f"  - {row['username']}")

        selected = input("Username to reset [admin]: ").strip() or "admin"
        user = con.execute(
            "SELECT id, username FROM users WHERE username=? AND role='admin'",
            (selected,),
        ).fetchone()

        if not user:
            print("That administrator username was not found. No changes made.")
            return

        while True:
            new_password = getpass("Enter a NEW password (at least 12 characters): ")
            confirm = getpass("Re-enter the new password: ")

            if len(new_password) < 12:
                print("Password is too short. Use at least 12 characters.")
                continue
            if new_password != confirm:
                print("The passwords do not match. Try again.")
                continue
            break

        con.execute(
            "UPDATE users SET password_hash=? WHERE id=?",
            (generate_password_hash(new_password), user["id"]),
        )
        con.commit()
        print(f"\nPassword reset successfully for admin account '{user['username']}'.")
        print("The new password was not displayed or saved by this script.")
        print("Restart the Flask app, then sign in with this username and new password.")

    finally:
        con.close()


if __name__ == "__main__":
    main()
