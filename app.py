"""CredMonitor web UI and API."""

import os
import secrets
import sqlite3
import tempfile
import threading
from functools import wraps
from pathlib import Path

from flask import (
    Blueprint,
    Flask,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect, generate_csrf
from werkzeug.security import check_password_hash, generate_password_hash

import database
from database import get_db
from monitor import Monitor
from targets import normalize

web = Blueprint("web", __name__)
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")
csrf = CSRFProtect()


def persistent_key(database_path):
    path = Path(str(database_path) + ".secret")
    if not path.exists():
        # Publish an already-written 0600 file atomically when processes race.
        with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
            tmp.write(secrets.token_hex(32).encode("ascii"))
            tmp.flush()
            try:
                os.link(tmp.name, path)
            except FileExistsError:
                pass
    key = path.read_text(encoding="ascii").strip()
    if len(key) < 32:
        raise RuntimeError("本地会话密钥文件无效")
    return key


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=os.getenv("DATABASE_PATH", "credmonitor.db"),
        SECRET_KEY=os.getenv("SECRET_KEY"),
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "false").lower() == "true",
        MAX_CONTENT_LENGTH=256 * 1024,
        WTF_CSRF_TIME_LIMIT=None,
        CHECK_WORKERS=int(os.getenv("CHECK_WORKERS", "6")),
    )
    if config:
        app.config.update(config)
    if not app.secret_key:
        app.secret_key = persistent_key(app.config["DATABASE"])
    if not 1 <= app.config["CHECK_WORKERS"] <= 32:
        raise ValueError("CHECK_WORKERS 必须在 1 到 32 之间")
    with app.app_context():
        database.init_db()
    app.extensions["monitor"] = Monitor(workers=app.config["CHECK_WORKERS"])

    @app.before_request
    def api_auth():
        if (
            request.path.startswith("/api/")
            and "user_id" not in session
            and request.endpoint != "web.csrf_token_api"
        ):
            return jsonify(success=False, error="登录已失效，请重新登录"), 401

    limiter.init_app(app)
    csrf.init_app(app)
    app.register_blueprint(web)

    @app.errorhandler(CSRFError)
    def invalid_token(exc):
        if request.path.startswith("/api/"):
            return jsonify(success=False, error="页面令牌失效，请刷新页面"), 400
        return "页面令牌失效，请刷新页面后重试", 400

    @app.errorhandler(429)
    def too_many(exc):
        message = "请求过于频繁，请稍后重试"
        if request.path.startswith("/api/"):
            return jsonify(success=False, error=message), 429
        return message, 429

    @app.after_request
    def headers(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return response

    return app


@web.get("/api/csrf")
def csrf_token_api():
    return jsonify(csrf_token=generate_csrf())


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("is_admin", False):
            return jsonify(success=False, error="权限不足，需要管理员权限"), 403
        return f(*args, **kwargs)

    return decorated


@web.get("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("web.login"))
    return render_template(
        "index.html",
        is_admin=session.get("is_admin", False),
        username=session["username"],
    )


@web.route("/login", methods=["GET", "POST"])
@limiter.limit("15 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        with get_db() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE username=?", (username,)
            ).fetchone()
        if (
            user
            and password
            and check_password_hash(user["password"], password + user["salt"])
        ):
            session.clear()
            session.update(
                user_id=user["id"],
                username=user["username"],
                is_admin=bool(user["is_admin"]),
            )
            return redirect(url_for("web.index"))
        flash("用户名或密码错误", "error")
    return render_template("login.html")


@web.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        if not username or not password:
            flash("请填写完整信息", "error")
            return render_template("register.html")
        with get_db() as conn:
            exists = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
        if not exists:
            salt = secrets.token_hex(16)
            hashed = generate_password_hash(password + salt)
            with get_db(write=True) as conn:
                created = conn.execute(
                    """INSERT INTO users(username,password,salt,is_admin)
                    SELECT ?,?,?,1 WHERE NOT EXISTS (SELECT 1 FROM users)""",
                    (username, hashed, salt),
                ).rowcount
            if created:
                flash("管理员账号注册成功，请登录", "success")
                return redirect(url_for("web.login"))
        flash("注册功能已关闭，请联系管理员添加账号", "error")
    return render_template("register.html")


@web.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("web.login"))


@web.post("/api/users")
@admin_required
def add_user():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not all(
        isinstance(data.get(k), str) and data[k] for k in ("username", "password")
    ):
        return jsonify(success=False, error="用户名和密码不能为空"), 400
    salt = secrets.token_hex(16)
    hashed = generate_password_hash(data["password"] + salt)
    try:
        with get_db(write=True) as conn:
            conn.execute(
                "INSERT INTO users(username,password,salt,is_admin) VALUES (?,?,?,?)",
                (
                    data["username"],
                    hashed,
                    salt,
                    1 if data.get("is_admin", False) else 0,
                ),
            )
    except sqlite3.IntegrityError:
        return jsonify(success=False, error="用户名已存在"), 400
    return jsonify(success=True, message=f"用户 {data['username']} 添加成功")


def serialize(domain, result=None):
    config = {
        k: domain[k]
        for k in (
            "id",
            "domain_name",
            "target_type",
            "target_value",
            "port",
            "created_at",
            "sort_order",
        )
    }
    config.update(
        domain_id=domain["id"],
        has_proxy=bool(domain["proxy"]),
        proxy=domain["proxy"] if session.get("is_admin") else None,
        status="unknown",
        checked_at=None,
        start_date=None,
        expiry_date=None,
        days_remaining=None,
        percentage=0,
        subject_cn=None,
        subject_o=None,
        subject_ou=None,
        issuer_o=None,
        issuer_cn=None,
        issuer_ou=None,
    )
    if result:
        config.update(result)
    return config


@web.get("/api/domains")
def list_domains():
    return jsonify([serialize(domain) for domain in database.get_domains()])


@web.post("/api/domains")
@admin_required
def add_domain():
    try:
        domain_id = database.insert_domain(normalize(request.get_json(silent=True)))
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400
    return jsonify(success=True, domain_id=domain_id)


@web.post("/api/domains/reorder")
@admin_required
def reorder_domains():
    data = request.get_json(silent=True)
    try:
        database.reorder(data.get("order") if isinstance(data, dict) else None)
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400
    return jsonify(success=True)


@web.delete("/api/domains/<int:domain_id>")
@admin_required
def delete_domain(domain_id):
    with get_db(write=True) as conn:
        deleted = conn.execute("DELETE FROM domains WHERE id=?", (domain_id,)).rowcount
    if not deleted:
        return jsonify(success=False, error="域名不存在"), 404
    return jsonify(success=True)


@web.post("/api/domains/<int:domain_id>/check")
@limiter.limit("60 per minute")
def check_single_domain(domain_id):
    with get_db() as conn:
        domain = conn.execute(
            "SELECT * FROM domains WHERE id=?", (domain_id,)
        ).fetchone()
    if not domain:
        return jsonify(success=False, error="域名不存在"), 404
    result = current_app.extensions["monitor"].check([domain])[0]
    return jsonify(serialize(domain, result))


@web.post("/api/domains/check-all")
@limiter.limit("30 per minute")
def check_all_domains():
    domains = database.get_domains()
    results = current_app.extensions["monitor"].check(domains)
    return jsonify(
        success=True,
        results=[serialize(d, r) for d, r in zip(domains, results, strict=True)],
    )


def run_background(app, stop):
    with app.app_context():
        while not stop.is_set():
            try:
                app.extensions["monitor"].check(database.get_domains())
            except Exception:
                app.logger.exception("后台检查失败")
            stop.wait(60)


if __name__ == "__main__":
    from waitress import serve

    app = create_app()
    stop = threading.Event()
    if os.getenv("BACKGROUND_CHECKS", "false").lower() == "true":
        threading.Thread(target=run_background, args=(app, stop), daemon=True).start()
    try:
        serve(
            app,
            host=os.getenv("HOST", "0.0.0.0"),
            port=int(os.getenv("PORT", "5000")),
            threads=8,
            max_request_body_size=app.config["MAX_CONTENT_LENGTH"],
        )
    finally:
        stop.set()
        app.extensions["monitor"].close()
