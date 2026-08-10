import mysql.connector
from flask import current_app, g


def get_db():
    if "db" not in g:
        factory = current_app.config.get("DATABASE_FACTORY")
        if factory:
            g.db = factory()
        else:
            g.db = mysql.connector.connect(
                host=current_app.config["DATABASE_HOST"],
                port=current_app.config["DATABASE_PORT"],
                user=current_app.config["DATABASE_USER"],
                password=current_app.config["DATABASE_PASSWORD"],
                database=current_app.config["DATABASE_NAME"],
                charset="utf8mb4",
                autocommit=False,
            )
    return g.db


def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None and hasattr(connection, "close"):
        connection.close()
