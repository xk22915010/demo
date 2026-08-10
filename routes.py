import re
import secrets

import mysql.connector
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from flask import Blueprint, jsonify, request, session

from .db import get_db

api = Blueprint("api", __name__)
password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,32}$")
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@api.before_request
def verify_csrf():
    if request.method not in WRITE_METHODS:
        return None
    expected = session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        return jsonify(error="CSRF 验证失败，请刷新页面重试"), 403
    return None


def json_body():
    if not request.is_json:
        return None
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def public_user(row):
    return {"id": row["id"], "username": row["username"]}


@api.get("/csrf")
def get_csrf():
    return jsonify(csrfToken=csrf_token())


@api.get("/health")
def health():
    return jsonify(status="ok")


@api.post("/register")
def register():
    data = json_body()
    if data is None:
        return jsonify(error="请求必须是 JSON"), 400

    username = str(data.get("username", "")).strip()
    password = data.get("password", "")
    if not USERNAME_PATTERN.fullmatch(username):
        return jsonify(error="用户名须为 3–32 位字母、数字或下划线"), 400
    if not isinstance(password, str) or not 8 <= len(password) <= 128:
        return jsonify(error="密码长度须为 8–128 位"), 400

    connection = get_db()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
            (username, password_hasher.hash(password)),
        )
        connection.commit()
    except mysql.connector.IntegrityError:
        connection.rollback()
        return jsonify(error="该用户名已被使用"), 409
    finally:
        cursor.close()
    return jsonify(message="注册成功，请登录"), 201


@api.post("/login")
def login():
    data = json_body()
    if data is None:
        return jsonify(error="请求必须是 JSON"), 400

    username = str(data.get("username", "")).strip()
    password = data.get("password", "")
    if not isinstance(password, str):
        password = ""

    connection = get_db()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT id, username, password_hash FROM users WHERE username = %s LIMIT 1",
            (username,),
        )
        user = cursor.fetchone()
    finally:
        cursor.close()

    if not user:
        return jsonify(error="用户名或密码错误"), 401
    try:
        password_hasher.verify(user["password_hash"], password)
    except (VerifyMismatchError, InvalidHashError):
        return jsonify(error="用户名或密码错误"), 401

    session.clear()
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify(user=public_user(user))


@api.post("/logout")
def logout():
    session.clear()
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(message="已安全退出")


@api.get("/me")
def me():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify(error="未登录"), 401

    connection = get_db()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id, username FROM users WHERE id = %s LIMIT 1", (user_id,))
        user = cursor.fetchone()
    finally:
        cursor.close()
    if not user:
        session.clear()
        return jsonify(error="未登录"), 401
    return jsonify(user=public_user(user))

