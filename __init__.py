import os
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix


def create_app(test_config=None):
    load_dotenv()
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("FLASK_SECRET_KEY", "development-only-change-me"),
        DATABASE_HOST=os.getenv("MYSQL_HOST", "127.0.0.1"),
        DATABASE_PORT=int(os.getenv("MYSQL_PORT", "3306")),
        DATABASE_USER=os.getenv("MYSQL_USER", "auth_app"),
        DATABASE_PASSWORD=os.getenv("MYSQL_PASSWORD", ""),
        DATABASE_NAME=os.getenv("MYSQL_DATABASE", "auth_app"),
        MAX_CONTENT_LENGTH=16 * 1024,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=24),
        SESSION_COOKIE_NAME="auth_session",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)

    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    from .routes import api
    app.register_blueprint(api, url_prefix="/api")
    from .db import close_db
    app.teardown_appcontext(close_db)

    @app.after_request
    def add_security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.errorhandler(413)
    def payload_too_large(_error):
        return jsonify(error="请求内容过大"), 413

    return app
