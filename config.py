import os
import secrets


class Config:
    SECRET_KEY = os.environ.get("REGDOM_SECRET_KEY") or secrets.token_hex(32)
    DATABASE_URL = os.environ.get(
        "REGDOM_DATABASE_URL",
        "dbname=bd_regime_domiciliar user=postgres password=1234 host=localhost port=5432",
    )
    UPLOAD_FOLDER = os.environ.get(
        "REGDOM_UPLOAD_FOLDER",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads"),
    )
    EXTENSOES_PERMITIDAS = {".pdf", ".png", ".jpg", ".jpeg", ".doc", ".docx", ".odt"}
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("REGDOM_HTTPS", "0") == "1"
    DEBUG = os.environ.get("REGDOM_DEBUG", "0") == "1"
