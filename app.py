import hashlib
import json
import os
import string
from functools import wraps

from flask import Flask, flash, redirect, render_template, request, session, url_for


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "users.json")
MAX_LOGIN_ATTEMPTS = 3
ADMIN_USERNAME = "ADMIN"

app = Flask(__name__)
app.secret_key = "change-this-secret-key"


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def verify_password(password: str, password_hash: str) -> bool:
    return hash_password(password) == password_hash


def validate_variant_28_password(password: str) -> bool:
    if len(password) < 3:
        return False
    if len(password) % 3 != 0:
        return False

    punct = set(string.punctuation)
    for idx, char in enumerate(password):
        mod = idx % 3
        if mod == 0 and not char.isalpha():
            return False
        if mod == 1 and char not in punct:
            return False
        if mod == 2 and not char.isdigit():
            return False
    return True


def ensure_data_file() -> None:
    if os.path.exists(DATA_FILE):
        return

    data = {
        "users": {
            ADMIN_USERNAME: {
                "password_hash": "",
                "blocked": False,
                "password_restrictions_enabled": True,
            }
        }
    }
    with open(DATA_FILE, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)


def load_data() -> dict:
    ensure_data_file()
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def save_data(data: dict) -> None:
    with open(DATA_FILE, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)


def get_user_record(username: str):
    data = load_data()
    return data["users"].get(username), data


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


def admin_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if session.get("username") != ADMIN_USERNAME:
            flash("Функція доступна тільки адміністратору.", "error")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)

    return wrapped_view


@app.route("/", methods=["GET", "POST"])
def login():
    if "username" in session:
        return redirect(url_for("dashboard"))

    session.setdefault("failed_attempts", 0)

    if request.method == "POST":
        if "exit" in request.form:
            return redirect(url_for("terminated"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user, data = get_user_record(username)
        if user is None:
            flash("Користувача не знайдено. Спробуйте ще раз або завершіть роботу.", "error")
            return render_template("login.html")

        if user["blocked"]:
            flash("Обліковий запис заблоковано адміністратором.", "error")
            return render_template("login.html")

        stored_hash = user["password_hash"]
        if stored_hash == "":
            if password != "":
                session["failed_attempts"] += 1
                if session["failed_attempts"] >= MAX_LOGIN_ATTEMPTS:
                    return redirect(url_for("terminated"))
                flash("Невірний пароль. Для першого входу пароль має бути порожнім.", "error")
                return render_template("login.html")
        else:
            if not verify_password(password, stored_hash):
                session["failed_attempts"] += 1
                if session["failed_attempts"] >= MAX_LOGIN_ATTEMPTS:
                    return redirect(url_for("terminated"))
                flash(
                    f"Невірний пароль. Спроба {session['failed_attempts']} із {MAX_LOGIN_ATTEMPTS}.",
                    "error",
                )
                return render_template("login.html")

        session["failed_attempts"] = 0
        session["username"] = username
        session["force_password_change"] = stored_hash == ""
        session["restrictions_enabled"] = user["password_restrictions_enabled"]
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/terminated")
def terminated():
    session.clear()
    return render_template("terminated.html")


@app.route("/dashboard")
@login_required
def dashboard():
    username = session["username"]
    user, _ = get_user_record(username)
    if user is None:
        session.clear()
        flash("Користувача видалено. Увійдіть повторно.", "error")
        return redirect(url_for("login"))

    if session.get("force_password_change"):
        return redirect(url_for("change_password", first=1))

    return render_template(
        "dashboard.html",
        username=username,
        is_admin=username == ADMIN_USERNAME,
    )


@app.route("/change_password", methods=["GET", "POST"])
@login_required
def change_password():
    username = session["username"]
    first_login = request.args.get("first", "0") == "1" or session.get("force_password_change", False)
    user, data = get_user_record(username)
    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        if "cancel" in request.form:
            if first_login:
                return redirect(url_for("terminated"))
            flash("Зміну пароля скасовано.", "info")
            return redirect(url_for("dashboard"))

        old_password = request.form.get("old_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if user["password_hash"] != "":
            if not verify_password(old_password, user["password_hash"]):
                flash("Старий пароль введено неправильно.", "error")
                return render_template("change_password.html", first_login=first_login)

        if new_password != confirm_password:
            flash("Підтвердження не збігається з новим паролем.", "error")
            return render_template("change_password.html", first_login=first_login)

        if user["password_restrictions_enabled"] and not validate_variant_28_password(new_password):
            flash(
                "Пароль не відповідає варіанту №28: має чергуватися "
                "літера -> знак пунктуації -> цифра.",
                "error",
            )
            return render_template("change_password.html", first_login=first_login)

        data["users"][username]["password_hash"] = hash_password(new_password)
        save_data(data)
        session["force_password_change"] = False
        flash("Пароль успішно змінено.", "success")
        return redirect(url_for("dashboard"))

    return render_template("change_password.html", first_login=first_login)


@app.route("/admin/users")
@login_required
@admin_required
def users_list():
    data = load_data()
    return render_template("users_list.html", users=data["users"])


@app.route("/admin/add_user", methods=["POST"])
@login_required
@admin_required
def add_user():
    username = request.form.get("new_username", "").strip()
    if not username:
        flash("Ім'я нового користувача не може бути порожнім.", "error")
        return redirect(url_for("users_list"))
    if username == ADMIN_USERNAME:
        flash("Ім'я ADMIN вже зарезервоване.", "error")
        return redirect(url_for("users_list"))

    data = load_data()
    if username in data["users"]:
        flash("Користувач із таким ім'ям вже існує.", "error")
        return redirect(url_for("users_list"))

    data["users"][username] = {
        "password_hash": "",
        "blocked": False,
        "password_restrictions_enabled": True,
    }
    save_data(data)
    flash("Користувача додано з порожнім паролем.", "success")
    return redirect(url_for("users_list"))


@app.route("/admin/toggle_block/<username>", methods=["POST"])
@login_required
@admin_required
def toggle_block(username: str):
    data = load_data()
    user = data["users"].get(username)
    if user is None:
        flash("Користувача не знайдено.", "error")
        return redirect(url_for("users_list"))
    if username == ADMIN_USERNAME:
        flash("Обліковий запис ADMIN не можна блокувати.", "error")
        return redirect(url_for("users_list"))

    user["blocked"] = not user["blocked"]
    save_data(data)
    flash("Статус блокування оновлено.", "success")
    return redirect(url_for("users_list"))


@app.route("/admin/toggle_restrictions/<username>", methods=["POST"])
@login_required
@admin_required
def toggle_restrictions(username: str):
    data = load_data()
    user = data["users"].get(username)
    if user is None:
        flash("Користувача не знайдено.", "error")
        return redirect(url_for("users_list"))

    user["password_restrictions_enabled"] = not user["password_restrictions_enabled"]
    save_data(data)
    flash("Параметр обмежень пароля оновлено.", "success")
    return redirect(url_for("users_list"))


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    ensure_data_file()
    app.run(debug=True)
