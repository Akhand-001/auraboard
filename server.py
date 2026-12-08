"""Web server and MongoDB/SQLite auth & workspace API for AuraBoard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import partial
import hashlib
import hmac
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import sqlite3
import sys
from typing import Any
from urllib.parse import urlparse

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

SESSION_COOKIE = "auraboard_session"
SESSION_TTL_DAYS = 30
PBKDF2_ITERATIONS = 200_000
MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MB limit for workspaces with uploaded photos
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
BLOCKED_EXTENSIONS = {".db", ".db-wal", ".db-shm", ".sqlite", ".py", ".toml", ".md", ".yaml", ".yml", ".txt"}
BLOCKED_NAMES = {"Dockerfile", "Procfile", "vercel.json"}


class EmailExistsError(Exception):
    """Raised when attempting to register an already-used email address."""


def load_dotenv_file(env_path: str | None = None) -> None:
    """Load key=value pairs from a local .env file without overriding existing env vars."""
    path = env_path or os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, val)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_str, salt_hex, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
    except (ValueError, TypeError):
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


class MongoStore:
    """Single MongoDB database with separate collections (schemas) for auth and workspaces."""

    backend_name = "mongodb"

    def __init__(
        self,
        uri: str,
        db_name: str,
        users_col: str = "users",
        sessions_col: str = "sessions",
        workspaces_col: str = "workspaces",
    ) -> None:
        from pymongo import ASCENDING, MongoClient

        self.db_name = db_name
        self.collection_names = {
            "users": users_col,
            "sessions": sessions_col,
            "workspaces": workspaces_col,
        }
        self.client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        self.client.admin.command("ping")

        self.db = self.client[db_name]
        self.users = self.db[users_col]
        self.sessions = self.db[sessions_col]
        self.workspaces = self.db[workspaces_col]

        # Enforce distinct schema indexes per collection
        self.users.create_index([("email", ASCENDING)], unique=True)
        self.sessions.create_index([("tokenHash", ASCENDING)], unique=True)
        self.sessions.create_index([("userId", ASCENDING)])
        self.sessions.create_index([("expiresAt", ASCENDING)], expireAfterSeconds=0)
        self.workspaces.create_index([("userId", ASCENDING)], unique=True)

    def create_user(
        self,
        name: str,
        email: str,
        password_hash: str,
        initial_workspace: dict[str, Any] | None = None,
    ) -> tuple[dict[str, str], dict[str, Any] | None, str | None]:
        from pymongo.errors import DuplicateKeyError

        now_iso = utc_now().isoformat()
        user_id = secrets.token_hex(12)
        doc = {
            "_id": user_id,
            "name": name,
            "email": email,
            "passwordHash": password_hash,
            "createdAt": now_iso,
        }
        try:
            self.users.insert_one(doc)
        except DuplicateKeyError as exc:
            raise EmailExistsError("An account with this email already exists.") from exc

        updated_at = None
        saved_ws = None
        if isinstance(initial_workspace, dict):
            updated_at = self.save_workspace(user_id, initial_workspace)
            saved_ws = initial_workspace
        return {"id": user_id, "name": name, "email": email}, saved_ws, updated_at

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        doc = self.users.find_one({"email": email})
        if not doc:
            return None
        return {
            "id": str(doc["_id"]),
            "name": doc["name"],
            "email": doc["email"],
            "password_hash": doc["passwordHash"],
        }

    def create_session(self, user_id: str) -> str:
        now = utc_now()
        expires = now + timedelta(days=SESSION_TTL_DAYS)
        token = secrets.token_urlsafe(32)
        self.sessions.insert_one(
            {
                "tokenHash": hash_token(token),
                "userId": user_id,
                "createdAt": now,
                "expiresAt": expires,
            }
        )
        return token

    def get_user_by_session(self, token: str) -> dict[str, str] | None:
        if not token:
            return None
        sess = self.sessions.find_one({"tokenHash": hash_token(token)})
        if not sess:
            return None
        expires_at = sess.get("expiresAt")
        if isinstance(expires_at, datetime):
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= utc_now():
                self.sessions.delete_one({"_id": sess["_id"]})
                return None
        user = self.users.find_one({"_id": sess["userId"]}, {"name": 1, "email": 1})
        if not user:
            return None
        return {"id": str(user["_id"]), "name": user["name"], "email": user["email"]}

    def delete_session(self, token: str) -> None:
        if token:
            self.sessions.delete_one({"tokenHash": hash_token(token)})

    def get_workspace(self, user_id: str) -> tuple[dict[str, Any] | None, str | None]:
        doc = self.workspaces.find_one({"userId": user_id}, {"data": 1, "updatedAt": 1})
        if not doc:
            return None, None
        data = doc.get("data")
        return (data if isinstance(data, dict) else None), doc.get("updatedAt")

    def save_workspace(self, user_id: str, workspace: dict[str, Any]) -> str:
        now_iso = utc_now().isoformat()
        self.workspaces.update_one(
            {"userId": user_id},
            {"$set": {"userId": user_id, "data": workspace, "updatedAt": now_iso}},
            upsert=True,
        )
        return now_iso


class SQLiteStore:
    """Local SQLite fallback store used only when MONGODB_URI is not configured."""

    backend_name = "sqlite"

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.db_name = os.path.basename(db_path)
        self.collection_names = {
            "users": "users",
            "sessions": "sessions",
            "workspaces": "workspaces",
        }
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workspaces (
                    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    data_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (utc_now().isoformat(),))

    def create_user(
        self,
        name: str,
        email: str,
        password_hash: str,
        initial_workspace: dict[str, Any] | None = None,
    ) -> tuple[dict[str, str], dict[str, Any] | None, str | None]:
        now_iso = utc_now().isoformat()
        user_id = secrets.token_hex(12)
        with self._connect() as conn:
            if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
                raise EmailExistsError("An account with this email already exists.")
            conn.execute(
                "INSERT INTO users (id, name, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (user_id, name, email, password_hash, now_iso),
            )
            saved_ws = None
            updated_at = None
            if isinstance(initial_workspace, dict):
                conn.execute(
                    "INSERT INTO workspaces (user_id, data_json, updated_at) VALUES (?, ?, ?)",
                    (user_id, json.dumps(initial_workspace), now_iso),
                )
                saved_ws = initial_workspace
                updated_at = now_iso
        return {"id": user_id, "name": name, "email": email}, saved_ws, updated_at

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, name, email, password_hash FROM users WHERE email = ?",
                (email,),
            ).fetchone()
            return dict(row) if row else None

    def create_session(self, user_id: str) -> str:
        now = utc_now()
        expires = now + timedelta(days=SESSION_TTL_DAYS)
        token = secrets.token_urlsafe(32)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (hash_token(token), user_id, now.isoformat(), expires.isoformat()),
            )
        return token

    def get_user_by_session(self, token: str) -> dict[str, str] | None:
        if not token:
            return None
        th = hash_token(token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.id, u.name, u.email, s.expires_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (th,),
            ).fetchone()
            if not row:
                return None
            if row["expires_at"] <= utc_now().isoformat():
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
                return None
            return {"id": row["id"], "name": row["name"], "email": row["email"]}

    def delete_session(self, token: str) -> None:
        if token:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))

    def get_workspace(self, user_id: str) -> tuple[dict[str, Any] | None, str | None]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT data_json, updated_at FROM workspaces WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if not row:
                return None, None
            try:
                return json.loads(row["data_json"]), row["updated_at"]
            except json.JSONDecodeError:
                return None, None

    def save_workspace(self, user_id: str, workspace: dict[str, Any]) -> str:
        now_iso = utc_now().isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO workspaces (user_id, data_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    data_json = excluded.data_json,
                    updated_at = excluded.updated_at
                """,
                (user_id, json.dumps(workspace), now_iso),
            )
        return now_iso


STORE: MongoStore | SQLiteStore | None = None


def init_store() -> MongoStore | SQLiteStore:
    """Initialize MongoDB when MONGODB_URI is provided, otherwise local SQLite."""
    global STORE
    load_dotenv_file()
    mongo_uri = os.environ.get("MONGODB_URI", "").strip()
    require_mongo = os.environ.get("REQUIRE_MONGODB", "").strip().lower() in {"1", "true", "yes"}

    if mongo_uri:
        db_name = os.environ.get("MONGODB_DB", "auraboard").strip() or "auraboard"
        users_col = os.environ.get("MONGODB_USERS_COLLECTION", "users").strip() or "users"
        sessions_col = os.environ.get("MONGODB_SESSIONS_COLLECTION", "sessions").strip() or "sessions"
        workspaces_col = os.environ.get("MONGODB_WORKSPACES_COLLECTION", "workspaces").strip() or "workspaces"
        STORE = MongoStore(
            uri=mongo_uri,
            db_name=db_name,
            users_col=users_col,
            sessions_col=sessions_col,
            workspaces_col=workspaces_col,
        )
        print(
            f"Connected to MongoDB database '{db_name}' "
            f"(collections: {users_col}, {sessions_col}, {workspaces_col})",
            flush=True,
        )
        return STORE

    if require_mongo:
        raise RuntimeError("MONGODB_URI is required when REQUIRE_MONGODB=true.")

    db_path = os.environ.get("AURABOARD_DB_PATH", os.path.join(BASE_DIR, "auraboard.db"))
    STORE = SQLiteStore(db_path)
    print(
        f"MONGODB_URI not set — using local SQLite fallback ({os.path.basename(db_path)}). "
        "Add MONGODB_URI to .env or environment variables to enable MongoDB.",
        flush=True,
    )
    return STORE


class AuraBoardHandler(SimpleHTTPRequestHandler):
    """Serve static frontend assets and JSON API endpoints for auth & workspaces."""

    def _store(self) -> MongoStore | SQLiteStore:
        if STORE is None:
            return init_store()
        return STORE

    def _is_secure_request(self) -> bool:
        proto = self.headers.get("X-Forwarded-Proto", "")
        return proto.split(",")[0].strip().lower() == "https"

    def _get_session_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _allowed_cors_origin(self) -> str | None:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return None
        configured = os.environ.get("CORS_ALLOWED_ORIGINS", "").strip()
        if not configured:
            return None
        allowed = [item.strip().rstrip("/") for item in configured.split(",") if item.strip()]
        if origin.rstrip("/") in allowed:
            return origin
        return None

    def _send_cors_headers(self) -> None:
        origin = self._allowed_cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
            self.send_header("Vary", "Origin")

    def _build_session_cookie(self, value: str, max_age: int) -> str:
        is_cross_origin = self._allowed_cors_origin() is not None and self._is_secure_request()
        same_site = "SameSite=None" if is_cross_origin else "SameSite=Lax"
        parts = [
            f"{SESSION_COOKIE}={value}",
            "Path=/",
            "HttpOnly",
            same_site,
            f"Max-Age={max_age}",
        ]
        if self._is_secure_request() or is_cross_origin:
            parts.append("Secure")
        return "; ".join(parts)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any] | None:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header."})
            return None
        if content_length <= 0 or content_length > MAX_BODY_BYTES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body is empty or too large."})
            return None
        raw = self.rfile.read(content_length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body."})
            return None
        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected a JSON object."})
            return None
        return data

    def _get_authenticated_user(self) -> dict[str, str] | None:
        token = self._get_session_token()
        if not token:
            return None
        return self._store().get_user_by_session(token)

    def _is_blocked_static_path(self, route_path: str) -> bool:
        clean = os.path.normpath(route_path.lstrip("/"))
        if clean.startswith(".."):
            return True
        parts = clean.split(os.sep)
        if any(part.startswith(".") for part in parts if part):
            return True
        _, ext = os.path.splitext(clean.lower())
        if ext in BLOCKED_EXTENSIONS:
            return True
        if os.path.basename(clean) in BLOCKED_NAMES:
            return True
        return False

    def do_GET(self) -> None:
        route_path = urlparse(self.path).path
        if route_path == "/api/health":
            store = self._store()
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "database": store.backend_name,
                    "dbName": store.db_name,
                    "collections": store.collection_names,
                },
            )
            return

        if route_path == "/api/auth/me":
            store = self._store()
            user = self._get_authenticated_user()
            if not user:
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "authenticated": False,
                        "user": None,
                        "storage": store.backend_name,
                        "dbName": store.db_name,
                    },
                )
                return
            workspace, updated_at = store.get_workspace(user["id"])
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "user": user,
                    "workspace": workspace,
                    "updatedAt": updated_at,
                    "storage": store.backend_name,
                    "dbName": store.db_name,
                },
            )
            return

        if route_path == "/api/workspace":
            store = self._store()
            user = self._get_authenticated_user()
            if not user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required."})
                return
            workspace, updated_at = store.get_workspace(user["id"])
            self._send_json(
                HTTPStatus.OK,
                {
                    "workspace": workspace,
                    "updatedAt": updated_at,
                    "storage": store.backend_name,
                },
            )
            return

        if route_path == "/":
            self.path = "/index.html"
        elif self._is_blocked_static_path(route_path):
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        super().do_GET()

    def do_HEAD(self) -> None:
        route_path = urlparse(self.path).path
        if route_path == "/":
            self.path = "/index.html"
        elif self._is_blocked_static_path(route_path):
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        super().do_HEAD()

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.end_headers()

    def do_POST(self) -> None:
        route_path = urlparse(self.path).path
        if route_path == "/api/auth/signup":
            self._handle_signup()
        elif route_path == "/api/auth/login":
            self._handle_login()
        elif route_path == "/api/auth/logout":
            self._handle_logout()
        elif route_path == "/api/workspace":
            self._handle_save_workspace()
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_PUT(self) -> None:
        route_path = urlparse(self.path).path
        if route_path == "/api/workspace":
            self._handle_save_workspace()
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def _handle_signup(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        name = str(body.get("name", "")).strip()
        email = str(body.get("email", "")).strip().lower()
        password = str(body.get("password", ""))
        initial_workspace = body.get("initialWorkspace")
        if not isinstance(initial_workspace, dict):
            initial_workspace = None

        if not name or len(name) > 80:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Please enter your name (1–80 characters)."})
            return
        if not EMAIL_RE.match(email):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Please enter a valid email address."})
            return
        if len(password) < 6:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Password must be at least 6 characters."})
            return

        store = self._store()
        try:
            user, saved_ws, updated_at = store.create_user(
                name=name,
                email=email,
                password_hash=hash_password(password),
                initial_workspace=initial_workspace,
            )
        except EmailExistsError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            return

        token = store.create_session(user["id"])
        cookie_header = self._build_session_cookie(token, SESSION_TTL_DAYS * 86400)
        self._send_json(
            HTTPStatus.CREATED,
            {
                "user": user,
                "workspace": saved_ws,
                "updatedAt": updated_at,
                "storage": store.backend_name,
                "dbName": store.db_name,
            },
            extra_headers=[("Set-Cookie", cookie_header)],
        )

    def _handle_login(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        email = str(body.get("email", "")).strip().lower()
        password = str(body.get("password", ""))

        if not email or not password:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Email and password are required."})
            return

        store = self._store()
        user_row = store.get_user_by_email(email)
        if not user_row or not verify_password(password, user_row["password_hash"]):
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid email or password."})
            return

        user = {"id": user_row["id"], "name": user_row["name"], "email": user_row["email"]}
        token = store.create_session(user["id"])
        workspace, updated_at = store.get_workspace(user["id"])
        cookie_header = self._build_session_cookie(token, SESSION_TTL_DAYS * 86400)
        self._send_json(
            HTTPStatus.OK,
            {
                "user": user,
                "workspace": workspace,
                "updatedAt": updated_at,
                "storage": store.backend_name,
                "dbName": store.db_name,
            },
            extra_headers=[("Set-Cookie", cookie_header)],
        )

    def _handle_logout(self) -> None:
        token = self._get_session_token()
        if token:
            self._store().delete_session(token)
        cleared_cookie = self._build_session_cookie("", 0)
        self._send_json(
            HTTPStatus.OK,
            {"ok": True},
            extra_headers=[("Set-Cookie", cleared_cookie)],
        )

    def _handle_save_workspace(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        workspace = body.get("workspace") if "workspace" in body else body
        if not isinstance(workspace, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid workspace payload."})
            return

        store = self._store()
        user = self._get_authenticated_user()
        if not user:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please log in to save to your account."})
            return

        updated_at = store.save_workspace(user["id"], workspace)
        self._send_json(
            HTTPStatus.OK,
            {"ok": True, "updatedAt": updated_at, "storage": store.backend_name},
        )


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main() -> None:
    init_store()
    port_arg = sys.argv[1] if len(sys.argv) > 1 else None
    port = int(os.environ.get("PORT") or port_arg or DEFAULT_PORT)
    # Bind to 0.0.0.0 when hosted (PORT env var set), otherwise localhost.
    default_host = "0.0.0.0" if "PORT" in os.environ else DEFAULT_HOST
    host = os.environ.get("HOST", default_host)

    handler = partial(AuraBoardHandler, directory=BASE_DIR)
    with ReusableThreadingHTTPServer((host, port), handler) as server:
        print(f"Serving AuraBoard at http://{host}:{port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down server.", flush=True)


if __name__ == "__main__":
    main()
