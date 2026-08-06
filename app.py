from __future__ import annotations

import csv, io, os, secrets, sqlite3, smtplib, ssl, mimetypes
from datetime import datetime, timezone, timedelta
from functools import wraps
from pathlib import Path
from email.message import EmailMessage

from flask import Flask, Response, abort, flash, redirect, render_template, request, session, url_for, send_file, jsonify, g
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "hsp.db"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
MEDIA_DIR = BASE_DIR / "static" / "media"
MEDIA_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "pdf", "txt"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "change-this-secret-before-publishing")
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_UPLOAD_MB", "5")) * 1024 * 1024
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)
LOGIN_ATTEMPTS: dict[str, list[datetime]] = {}
RATE_BUCKETS: dict[str, list[datetime]] = {}

PRODUCTION = os.getenv("FLASK_ENV", "development").lower() == "production"
if PRODUCTION and app.config["SECRET_KEY"] == "change-this-secret-before-publishing":
    raise RuntimeError("Set a strong SECRET_KEY before production deployment.")



def client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    return (forwarded.split(",")[0].strip() if forwarded else (request.remote_addr or "unknown"))[:64]


def rate_limit(key: str, limit: int, window_minutes: int) -> bool:
    now = datetime.now(timezone.utc)
    bucket = RATE_BUCKETS.setdefault(key, [])
    cutoff = now - timedelta(minutes=window_minutes)
    bucket[:] = [stamp for stamp in bucket if stamp > cutoff]
    if len(bucket) >= limit:
        return False
    bucket.append(now)
    return True


def csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf() -> None:
    sent = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    if not sent or not expected or not secrets.compare_digest(sent, expected):
        abort(400, description="Invalid CSRF token")


def valid_upload_signature(path: Path, ext: str) -> bool:
    head = path.read_bytes()[:16]
    if ext in {"jpg", "jpeg"}: return head.startswith(b"\\xff\\xd8\\xff")
    if ext == "png": return head.startswith(b"\\x89PNG\\r\\n\\x1a\\n")
    if ext == "webp": return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if ext == "pdf": return head.startswith(b"%PDF-")
    if ext == "txt":
        try:
            path.read_text(encoding="utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return False


def send_email(subject: str, recipients: list[str], text: str) -> bool:
    host = os.getenv("SMTP_HOST", "").strip()
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    sender = os.getenv("SMTP_FROM", username).strip()
    if not host or not sender or not recipients:
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(text)
    port = int(os.getenv("SMTP_PORT", "587"))
    use_ssl = os.getenv("SMTP_SSL", "0") == "1"
    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=15, context=ssl.create_default_context()) as server:
                if username: server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=15) as server:
                server.ehlo()
                if os.getenv("SMTP_STARTTLS", "1") == "1":
                    server.starttls(context=ssl.create_default_context())
                    server.ehlo()
                if username: server.login(username, password)
                server.send_message(msg)
        return True
    except Exception as exc:
        try: log("email_error", f"{subject}: {exc}")
        except Exception: pass
        return False


@app.before_request
def security_before_request():
    g.request_id = secrets.token_hex(8)
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        validate_csrf()


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none';"
    )
    if PRODUCTION:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Request-ID"] = g.get("request_id", "")
    return response

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    schema = """
    CREATE TABLE IF NOT EXISTS tickets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ticket_code TEXT UNIQUE,
      access_token TEXT UNIQUE,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT,
      service TEXT NOT NULL,
      message TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'جديدة',
      priority TEXT NOT NULL DEFAULT 'عادي',
      admin_note TEXT NOT NULL DEFAULT '',
      attachment TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      ip_address TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS replies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ticket_id INTEGER NOT NULL,
      sender TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY(ticket_id) REFERENCES tickets(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS activity_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      details TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS admin_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS articles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      slug TEXT UNIQUE NOT NULL,
      category TEXT NOT NULL DEFAULT 'أمن سيبراني',
      summary TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'مسودة',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS media (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      filename TEXT NOT NULL,
      original_name TEXT NOT NULL,
      alt_text TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'مشروع تقني',
      summary TEXT NOT NULL DEFAULT '',
      technologies TEXT NOT NULL DEFAULT '',
      project_url TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'مسودة',
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS quick_replies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    """
    with db() as conn:
        conn.executescript(schema)
        if not conn.execute("SELECT 1 FROM admin_users LIMIT 1").fetchone():
            conn.execute("INSERT INTO admin_users(username,password_hash,created_at) VALUES(?,?,?)", (os.getenv("ADMIN_USERNAME", "hisham"), generate_password_hash(os.getenv("ADMIN_PASSWORD", "ChangeMe123!")), now_iso()))
        defaults = {
            "site_name": "Hisham Security Platform",
            "site_tagline": "Cyber Security • Digital Forensics • Cybercrime Consulting",
            "hero_name_ar": "هشام عثمان",
            "hero_name_en": "HISHAM OTHMAN",
            "hero_title_ar": "اختصاصي أمن سيبراني • خبير بالتحقيقات الرقمية ومكافحة الجرائم الإلكترونية",
            "hero_title_en": "CYBER SECURITY • DIGITAL FORENSICS • CYBERCRIME CONSULTING",
            "hero_description_ar": "أحلّل الحوادث والتهديدات الرقمية بعقلية هجومية ودفاعية، أوثّق الأدلة الإلكترونية، وأقدّم حلولًا لحماية الحسابات والأنظمة ضمن أعمال قانونية ومصرّح بها.",
            "hero_description_en": "I analyze digital incidents and threats from offensive and defensive perspectives, document digital evidence, and provide protection solutions within legal and authorized work.",
            "contact_email": "hsy13067@gmail.com",
            "facebook": "https://facebook.com/Hisham1Othman1",
            "instagram": "https://www.instagram.com/hes4h1/",
            "telegram": "https://t.me/hisham_othman1",
            "accent_color": "#00a9ff"
        }
        for k,v in defaults.items():
            conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k,v))
        # Safe migrations for older databases
        ticket_columns = {r[1] for r in conn.execute("PRAGMA table_info(tickets)")}
        if "admin_unread" not in ticket_columns:
            conn.execute("ALTER TABLE tickets ADD COLUMN admin_unread INTEGER NOT NULL DEFAULT 1")
        if "client_unread" not in ticket_columns:
            conn.execute("ALTER TABLE tickets ADD COLUMN client_unread INTEGER NOT NULL DEFAULT 0")
        if not conn.execute("SELECT 1 FROM quick_replies LIMIT 1").fetchone():
            samples = [
                ("طلب معلومات إضافية", "مرحبًا، شكرًا لتواصلك. أرسل من فضلك تفاصيل إضافية ولقطة شاشة للخطأ بعد إخفاء أي كلمات مرور أو رموز تحقق."),
                ("تم استلام الحالة", "تم استلام تفاصيل الحالة وبدأت مراجعتها. سأحدّث التذكرة عند اكتمال التحليل الأولي."),
                ("إرشادات حفظ الأدلة", "يرجى عدم حذف الرسائل أو تعديل الملفات الأصلية. احتفظ بلقطات الشاشة والروابط والتوقيتات، وأرسل نسخة بعد إخفاء البيانات الحساسة."),
            ]
            conn.executemany("INSERT INTO quick_replies(title,body,created_at) VALUES(?,?,?)", [(a,b,now_iso()) for a,b in samples])


def log(action: str, details: str = ""):
    with db() as conn:
        conn.execute("INSERT INTO activity_logs(action,details,created_at) VALUES(?,?,?)", (action, details, now_iso()))


def save_upload(file, ticket_code: str) -> str:
    if not file or not file.filename or "." not in file.filename:
        return ""
    ext = file.filename.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return ""
    name = secure_filename(f"{ticket_code}-{secrets.token_hex(8)}.{ext}")
    destination = UPLOAD_DIR / name
    file.save(destination)
    if not valid_upload_signature(destination, ext):
        destination.unlink(missing_ok=True)
        return ""
    return name


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapped


def get_settings():
    with db() as conn:
        return {r["key"]: r["value"] for r in conn.execute("SELECT key,value FROM settings")}


@app.context_processor
def inject_site_settings():
    return {"site_settings": get_settings(), "csrf_token": csrf_token}


@app.get("/")
def home():
    with db() as conn:
        projects = conn.execute("SELECT * FROM projects WHERE status='منشور' ORDER BY sort_order,id DESC LIMIT 9").fetchall()
        latest_articles = conn.execute("SELECT * FROM articles WHERE status='منشور' ORDER BY id DESC LIMIT 6").fetchall()
    return render_template("index.html", projects=projects, latest_articles=latest_articles)


@app.post("/consultation")
def submit_consultation():
    if not rate_limit(f"consult:{client_ip()}", 5, 30):
        abort(429, description="Too many requests")
    if request.form.get("website"):
        return redirect(url_for("home"))
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    service = request.form.get("service", "").strip()
    message = request.form.get("message", "").strip()
    priority = request.form.get("priority", "عادي")
    if priority not in {"عادي", "عالي", "عاجل"}:
        priority = "عادي"
    if not request.form.get("consent") or not name or "@" not in email or not service or len(message) < 20:
        flash("تحقق من البيانات واكتب شرحًا لا يقل عن 20 حرفًا.", "error")
        return redirect(url_for("home") + "#contact")
    token = secrets.token_urlsafe(28)
    created = now_iso()
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO tickets(access_token,name,email,phone,service,message,priority,created_at,updated_at,ip_address) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (token, name, email, phone, service, message, priority, created, created, client_ip()),
        )
        ticket_id = cur.lastrowid
        code = f"HSP-{datetime.now().year}-{ticket_id:06d}"
        conn.execute("UPDATE tickets SET ticket_code=? WHERE id=?", (code, ticket_id))
        conn.execute("INSERT INTO replies(ticket_id,sender,body,created_at) VALUES(?,?,?,?)", (ticket_id, "client", message, created))
    attachment = save_upload(request.files.get("attachment"), code)
    if attachment:
        with db() as conn:
            conn.execute("UPDATE tickets SET attachment=? WHERE id=?", (attachment, ticket_id))
    log("new_ticket", code)
    settings = get_settings()
    admin_email = settings.get("contact_email", "").strip()
    if admin_email:
        send_email(f"تذكرة جديدة {code}", [admin_email], f"الاسم: {name}\nالبريد: {email}\nالخدمة: {service}\nالأولوية: {priority}\n\n{message}")
    send_email(f"تم استلام طلبك {code}", [email], f"مرحبًا {name}،\nتم استلام طلبك بنجاح. رقم المتابعة: {code}\nاحتفظ برابط المتابعة ولا تشاركه مع الآخرين.")
    flash(f"تم إنشاء التذكرة بنجاح. رقم المتابعة: {code}", "success")
    return redirect(url_for("customer_ticket", token=token))


@app.get("/ticket/<token>")
def customer_ticket(token):
    with db() as conn:
        ticket = conn.execute("SELECT * FROM tickets WHERE access_token=?", (token,)).fetchone()
        if not ticket:
            abort(404)
        replies = conn.execute("SELECT * FROM replies WHERE ticket_id=? ORDER BY id", (ticket["id"],)).fetchall()
        conn.execute("UPDATE tickets SET client_unread=0 WHERE id=?", (ticket["id"],))
    return render_template("customer_ticket.html", ticket=ticket, replies=replies)


@app.post("/ticket/<token>/reply")
def customer_reply(token):
    if not rate_limit(f"ticket-reply:{client_ip()}:{token[:12]}", 10, 15):
        abort(429, description="Too many replies")
    body = request.form.get("body", "").strip()
    with db() as conn:
        ticket = conn.execute("SELECT * FROM tickets WHERE access_token=?", (token,)).fetchone()
        if not ticket:
            abort(404)
        if ticket["status"] == "مغلقة":
            flash("هذه التذكرة مغلقة.", "error")
            return redirect(url_for("customer_ticket", token=token))
        if len(body) < 2:
            flash("اكتب ردًا واضحًا.", "error")
            return redirect(url_for("customer_ticket", token=token))
        conn.execute("INSERT INTO replies(ticket_id,sender,body,created_at) VALUES(?,?,?,?)", (ticket["id"], "client", body, now_iso()))
        conn.execute("UPDATE tickets SET status='بانتظار الإدارة',admin_unread=1,updated_at=? WHERE id=?", (now_iso(), ticket["id"]))
    log("client_reply", ticket["ticket_code"])
    admin_email = get_settings().get("contact_email", "").strip()
    if admin_email:
        send_email(f"رد عميل على {ticket['ticket_code']}", [admin_email], f"العميل: {ticket['name']} <{ticket['email']}>\n\n{body}")
    flash("تم إرسال ردك.", "success")
    return redirect(url_for("customer_ticket", token=token))


@app.get("/ticket/<token>/attachment")
def customer_attachment(token):
    with db() as conn:
        ticket = conn.execute("SELECT attachment FROM tickets WHERE access_token=?", (token,)).fetchone()
    if not ticket or not ticket["attachment"]:
        abort(404)
    path = UPLOAD_DIR / ticket["attachment"]
    if not path.exists(): abort(404)
    return send_file(path, as_attachment=True, download_name=path.name)


@app.get("/admin/ticket/<int:ticket_id>/attachment")
@admin_required
def admin_attachment(ticket_id):
    with db() as conn:
        ticket = conn.execute("SELECT attachment FROM tickets WHERE id=?", (ticket_id,)).fetchone()
    if not ticket or not ticket["attachment"]: abort(404)
    path = UPLOAD_DIR / ticket["attachment"]
    if not path.exists(): abort(404)
    return send_file(path, as_attachment=True, download_name=path.name)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    ip = client_ip()
    now = datetime.now(timezone.utc)
    LOGIN_ATTEMPTS[ip] = [x for x in LOGIN_ATTEMPTS.get(ip, []) if now - x < timedelta(minutes=15)]
    if request.method == "POST":
        if len(LOGIN_ATTEMPTS[ip]) >= 5:
            flash("محاولات كثيرة. انتظر 15 دقيقة.", "error")
        else:
            with db() as conn:
                admin = conn.execute("SELECT * FROM admin_users WHERE username=?", (request.form.get("username", "").strip(),)).fetchone()
            if admin and check_password_hash(admin["password_hash"], request.form.get("password", "")):
                session.clear(); session.permanent = True; session["admin"] = True; session["admin_user"] = admin["username"]; csrf_token(); LOGIN_ATTEMPTS.pop(ip, None); log("admin_login", ip)
                return redirect(url_for("admin_dashboard"))
            LOGIN_ATTEMPTS[ip].append(now)
            flash("بيانات الدخول غير صحيحة.", "error")
    return render_template("admin_login.html")


@app.get("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.get("/admin")
@admin_required
def admin_dashboard():
    status = request.args.get("status", "").strip()
    priority = request.args.get("priority", "").strip()
    q = request.args.get("q", "").strip()
    sql = "SELECT * FROM tickets WHERE 1=1"
    params = []
    if status:
        sql += " AND status=?"; params.append(status)
    if priority:
        sql += " AND priority=?"; params.append(priority)
    if q:
        like = f"%{q}%"
        sql += " AND (ticket_code LIKE ? OR name LIKE ? OR email LIKE ? OR service LIKE ? OR message LIKE ?)"
        params += [like] * 5
    sql += " ORDER BY CASE priority WHEN 'عاجل' THEN 0 WHEN 'عالي' THEN 1 ELSE 2 END, id DESC"
    now = datetime.now(timezone.utc)
    with db() as conn:
        rows = conn.execute(sql, params).fetchall()
        counts = {r["status"]: r["c"] for r in conn.execute("SELECT status,COUNT(*) c FROM tickets GROUP BY status")}
        total = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        today_count = conn.execute("SELECT COUNT(*) FROM tickets WHERE substr(created_at,1,10)=?", (now.date().isoformat(),)).fetchone()[0]
        urgent_count = conn.execute("SELECT COUNT(*) FROM tickets WHERE priority='عاجل' AND status!='مغلقة'").fetchone()[0]
        unread_count = conn.execute("SELECT COUNT(*) FROM tickets WHERE admin_unread=1").fetchone()[0]
        service_counts = conn.execute("SELECT service,COUNT(*) c FROM tickets GROUP BY service ORDER BY c DESC LIMIT 5").fetchall()
        daily_rows = conn.execute("SELECT substr(created_at,1,10)d,COUNT(*)c FROM tickets WHERE substr(created_at,1,10)>=? GROUP BY d", ((now-timedelta(days=6)).date().isoformat(),)).fetchall()
        recent = conn.execute("SELECT * FROM tickets ORDER BY id DESC LIMIT 5").fetchall()
    dm = {r["d"]: r["c"] for r in daily_rows}
    days = []
    for i in range(7):
        d = (now - timedelta(days=6-i)).date()
        days.append({"date": d.isoformat(), "count": dm.get(d.isoformat(), 0)})
    return render_template("admin.html", rows=rows, counts=counts, status=status, priority=priority, q=q, total=total, today_count=today_count, urgent_count=urgent_count, unread_count=unread_count, service_counts=service_counts, days=days, recent=recent)


@app.get("/admin/ticket/<int:ticket_id>")
@admin_required
def admin_ticket(ticket_id):
    with db() as conn:
        ticket = conn.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        if not ticket:
            abort(404)
        replies = conn.execute("SELECT * FROM replies WHERE ticket_id=? ORDER BY id", (ticket_id,)).fetchall()
        quick_replies = conn.execute("SELECT * FROM quick_replies ORDER BY title").fetchall()
        conn.execute("UPDATE tickets SET admin_unread=0 WHERE id=?", (ticket_id,))
    return render_template("admin_ticket.html", ticket=ticket, replies=replies, quick_replies=quick_replies)


@app.post("/admin/ticket/<int:ticket_id>/reply")
@admin_required
def admin_reply(ticket_id):
    body = request.form.get("body", "").strip()
    status = request.form.get("status", "بانتظار العميل")
    if status not in {"قيد المعالجة", "بانتظار العميل", "مغلقة"}:
        status = "قيد المعالجة"
    if len(body) < 2:
        flash("اكتب ردًا واضحًا.", "error")
        return redirect(url_for("admin_ticket", ticket_id=ticket_id))
    with db() as conn:
        ticket = conn.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        if not ticket:
            abort(404)
        conn.execute("INSERT INTO replies(ticket_id,sender,body,created_at) VALUES(?,?,?,?)", (ticket_id, "admin", body, now_iso()))
        conn.execute("UPDATE tickets SET status=?,client_unread=1,updated_at=? WHERE id=?", (status, now_iso(), ticket_id))
    log("admin_reply", ticket["ticket_code"])
    send_email(f"تحديث على تذكرتك {ticket['ticket_code']}", [ticket["email"]], f"مرحبًا {ticket['name']}،\nيوجد رد جديد على تذكرتك:\n\n{body}\n\nافتح رابط المتابعة الذي حصلت عليه عند إنشاء التذكرة.")
    flash("تم حفظ الرد.", "success")
    return redirect(url_for("admin_ticket", ticket_id=ticket_id))


@app.post("/admin/<int:item_id>/update")
@admin_required
def admin_update(item_id):
    status = request.form.get("status", "جديدة")
    priority = request.form.get("priority", "عادي")
    note = request.form.get("admin_note", "").strip()
    allowed_status = {"جديدة", "قيد المعالجة", "بانتظار العميل", "بانتظار الإدارة", "مغلقة"}
    if status not in allowed_status: status = "جديدة"
    if priority not in {"عادي", "عالي", "عاجل"}: priority = "عادي"
    with db() as conn:
        conn.execute("UPDATE tickets SET status=?,priority=?,admin_note=?,updated_at=? WHERE id=?", (status, priority, note, now_iso(), item_id))
    flash("تم تحديث التذكرة.", "success")
    return redirect(request.referrer or url_for("admin_dashboard"))


@app.post("/admin/<int:item_id>/delete")
@admin_required
def admin_delete(item_id):
    with db() as conn:
        ticket = conn.execute("SELECT attachment,ticket_code FROM tickets WHERE id=?", (item_id,)).fetchone()
        conn.execute("DELETE FROM tickets WHERE id=?", (item_id,))
    if ticket and ticket["attachment"]:
        (UPLOAD_DIR / ticket["attachment"]).unlink(missing_ok=True)
    flash("تم حذف التذكرة.", "success")
    return redirect(url_for("admin_dashboard"))


@app.get("/admin/export.csv")
@admin_required
def admin_export():
    with db() as conn:
        rows = conn.execute("SELECT * FROM tickets ORDER BY id DESC").fetchall()
    output = io.StringIO(); writer = csv.writer(output)
    writer.writerow(["Ticket", "Name", "Email", "Phone", "Service", "Priority", "Status", "Created", "Message"])
    for r in rows:
        writer.writerow([r["ticket_code"], r["name"], r["email"], r["phone"], r["service"], r["priority"], r["status"], r["created_at"], r["message"]])
    return Response("\ufeff" + output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=hsp-tickets.csv"})


@app.get("/admin/backup")
@admin_required
def admin_backup():
    return send_file(DB_PATH, as_attachment=True, download_name=f"hsp-backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db")


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    with db() as conn:
        if request.method == "POST":
            for key in ["site_name", "site_tagline", "hero_name_ar", "hero_name_en", "hero_title_ar", "hero_title_en", "hero_description_ar", "hero_description_en", "contact_email", "facebook", "instagram", "telegram", "accent_color"]:
                conn.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, request.form.get(key, "").strip()))
            log("settings_update", session.get("admin_user", "admin"))
            flash("تم حفظ إعدادات الموقع.", "success")
            return redirect(url_for("admin_settings"))
        settings = {r["key"]: r["value"] for r in conn.execute("SELECT key,value FROM settings")}
    return render_template("admin_settings.html", settings=settings)


@app.route("/admin/media", methods=["GET", "POST"])
@admin_required
def admin_media():
    if request.method == "POST":
        file = request.files.get("file")
        alt_text = request.form.get("alt_text", "").strip()
        if not file or not file.filename or "." not in file.filename:
            flash("اختر صورة صالحة.", "error")
        else:
            ext = file.filename.rsplit(".", 1)[1].lower()
            if ext not in {"png", "jpg", "jpeg", "webp"}:
                flash("المسموح: PNG, JPG, JPEG, WEBP.", "error")
            else:
                filename = secure_filename(f"media-{secrets.token_hex(8)}.{ext}")
                media_path = MEDIA_DIR / filename
                file.save(media_path)
                if not valid_upload_signature(media_path, ext):
                    media_path.unlink(missing_ok=True)
                    flash("محتوى الملف لا يطابق نوع الصورة.", "error")
                    return redirect(url_for("admin_media"))
                with db() as conn:
                    conn.execute("INSERT INTO media(filename,original_name,alt_text,created_at) VALUES(?,?,?,?)", (filename, file.filename, alt_text, now_iso()))
                log("media_upload", filename)
                flash("تم رفع الصورة.", "success")
                return redirect(url_for("admin_media"))
    with db() as conn:
        rows = conn.execute("SELECT * FROM media ORDER BY id DESC").fetchall()
    return render_template("admin_media.html", rows=rows)


@app.post("/admin/media/<int:item_id>/delete")
@admin_required
def admin_media_delete(item_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM media WHERE id=?", (item_id,)).fetchone()
        if row:
            conn.execute("DELETE FROM media WHERE id=?", (item_id,))
    if row:
        (MEDIA_DIR / row["filename"]).unlink(missing_ok=True)
        log("media_delete", row["filename"])
    flash("تم حذف الصورة.", "success")
    return redirect(url_for("admin_media"))


@app.route("/admin/security", methods=["GET", "POST"])
@admin_required
def admin_security():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        with db() as conn:
            admin = conn.execute("SELECT * FROM admin_users WHERE username=?", (session.get("admin_user"),)).fetchone()
            if not admin or not check_password_hash(admin["password_hash"], current):
                flash("كلمة المرور الحالية غير صحيحة.", "error")
            elif len(new_password) < 10:
                flash("كلمة المرور الجديدة يجب ألا تقل عن 10 محارف.", "error")
            elif new_password != confirm:
                flash("تأكيد كلمة المرور غير مطابق.", "error")
            else:
                conn.execute("UPDATE admin_users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), admin["id"]))
                log("password_change", session.get("admin_user", "admin"))
                flash("تم تغيير كلمة المرور بنجاح.", "success")
                return redirect(url_for("admin_security"))
    return render_template("admin_security.html")


@app.get("/admin/activity")
@admin_required
def admin_activity():
    with db() as conn:
        rows = conn.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 250").fetchall()
    return render_template("admin_activity.html", rows=rows)


def slugify(value: str) -> str:
    value = value.strip().lower()
    out = []
    for ch in value:
        if ch.isalnum():
            out.append(ch)
        elif ch in {" ", "-", "_"}:
            out.append("-")
    slug = "".join(out)
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug.strip("-") or f"article-{secrets.token_hex(4)}"


@app.get("/admin/customers")
@admin_required
def admin_customers():
    q = request.args.get("q", "").strip()
    sql = """SELECT email, MAX(name) name, MAX(phone) phone, COUNT(*) ticket_count,
                    SUM(CASE WHEN status!='مغلقة' THEN 1 ELSE 0 END) open_count,
                    MAX(created_at) last_seen
             FROM tickets WHERE 1=1"""
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (name LIKE ? OR email LIKE ? OR phone LIKE ?)"
        params += [like, like, like]
    sql += " GROUP BY email ORDER BY last_seen DESC"
    with db() as conn:
        customers = conn.execute(sql, params).fetchall()
    return render_template("admin_customers.html", customers=customers, q=q)


@app.get("/admin/customer")
@admin_required
def admin_customer():
    email = request.args.get("email", "").strip().lower()
    with db() as conn:
        tickets = conn.execute("SELECT * FROM tickets WHERE email=? ORDER BY id DESC", (email,)).fetchall()
    if not tickets:
        abort(404)
    return render_template("admin_customer.html", customer=tickets[0], tickets=tickets)


@app.route("/admin/articles", methods=["GET", "POST"])
@admin_required
def admin_articles():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        slug = slugify(request.form.get("slug", "") or title)
        category = request.form.get("category", "أمن سيبراني").strip()
        summary = request.form.get("summary", "").strip()
        body = request.form.get("body", "").strip()
        status = request.form.get("status", "مسودة")
        if status not in {"مسودة", "منشور"}: status = "مسودة"
        if len(title) < 3 or len(body) < 20:
            flash("أدخل عنوانًا ومحتوى واضحًا للمقال.", "error")
        else:
            try:
                with db() as conn:
                    conn.execute("INSERT INTO articles(title,slug,category,summary,body,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)", (title,slug,category,summary,body,status,now_iso(),now_iso()))
                log("article_create", slug)
                flash("تم حفظ المقال.", "success")
                return redirect(url_for("admin_articles"))
            except sqlite3.IntegrityError:
                flash("الرابط المختصر مستخدم مسبقًا.", "error")
    with db() as conn:
        articles = conn.execute("SELECT * FROM articles ORDER BY id DESC").fetchall()
    return render_template("admin_articles.html", articles=articles)


@app.route("/admin/article/<int:article_id>", methods=["GET", "POST"])
@admin_required
def admin_article_edit(article_id):
    with db() as conn:
        article = conn.execute("SELECT * FROM articles WHERE id=?", (article_id,)).fetchone()
        if not article: abort(404)
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            slug = slugify(request.form.get("slug", "") or title)
            category = request.form.get("category", "أمن سيبراني").strip()
            summary = request.form.get("summary", "").strip()
            body = request.form.get("body", "").strip()
            status = request.form.get("status", "مسودة")
            if status not in {"مسودة", "منشور"}: status = "مسودة"
            try:
                conn.execute("UPDATE articles SET title=?,slug=?,category=?,summary=?,body=?,status=?,updated_at=? WHERE id=?", (title,slug,category,summary,body,status,now_iso(),article_id))
                log("article_update", slug)
                flash("تم تحديث المقال.", "success")
                return redirect(url_for("admin_articles"))
            except sqlite3.IntegrityError:
                flash("الرابط المختصر مستخدم مسبقًا.", "error")
        article = conn.execute("SELECT * FROM articles WHERE id=?", (article_id,)).fetchone()
    return render_template("admin_article_edit.html", article=article)


@app.post("/admin/article/<int:article_id>/delete")
@admin_required
def admin_article_delete(article_id):
    with db() as conn:
        article = conn.execute("SELECT slug FROM articles WHERE id=?", (article_id,)).fetchone()
        conn.execute("DELETE FROM articles WHERE id=?", (article_id,))
    if article: log("article_delete", article["slug"])
    flash("تم حذف المقال.", "success")
    return redirect(url_for("admin_articles"))


@app.get("/blog/<slug>")
def public_article(slug):
    with db() as conn:
        article = conn.execute("SELECT * FROM articles WHERE slug=? AND status='منشور'", (slug,)).fetchone()
    if not article: abort(404)
    return render_template("public_article.html", article=article)


@app.route("/admin/projects", methods=["GET", "POST"])
@admin_required
def admin_projects():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "مشروع تقني").strip()
        summary = request.form.get("summary", "").strip()
        technologies = request.form.get("technologies", "").strip()
        project_url = request.form.get("project_url", "").strip()
        status = request.form.get("status", "مسودة")
        sort_order = request.form.get("sort_order", "0").strip()
        if status not in {"مسودة", "منشور"}: status = "مسودة"
        try: sort_order = int(sort_order)
        except ValueError: sort_order = 0
        if len(title) < 3 or len(summary) < 10:
            flash("أدخل عنوانًا ووصفًا واضحًا للمشروع.", "error")
        else:
            with db() as conn:
                conn.execute("INSERT INTO projects(title,category,summary,technologies,project_url,status,sort_order,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)", (title,category,summary,technologies,project_url,status,sort_order,now_iso(),now_iso()))
            log("project_create", title)
            flash("تم حفظ المشروع.", "success")
            return redirect(url_for("admin_projects"))
    with db() as conn:
        projects = conn.execute("SELECT * FROM projects ORDER BY sort_order,id DESC").fetchall()
    return render_template("admin_projects.html", projects=projects)


@app.route("/admin/project/<int:project_id>", methods=["GET", "POST"])
@admin_required
def admin_project_edit(project_id):
    with db() as conn:
        project = conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if not project: abort(404)
        if request.method == "POST":
            title=request.form.get("title","").strip(); category=request.form.get("category","مشروع تقني").strip()
            summary=request.form.get("summary","").strip(); technologies=request.form.get("technologies","").strip()
            project_url=request.form.get("project_url","").strip(); status=request.form.get("status","مسودة")
            try: sort_order=int(request.form.get("sort_order","0"))
            except ValueError: sort_order=0
            if status not in {"مسودة","منشور"}: status="مسودة"
            conn.execute("UPDATE projects SET title=?,category=?,summary=?,technologies=?,project_url=?,status=?,sort_order=?,updated_at=? WHERE id=?", (title,category,summary,technologies,project_url,status,sort_order,now_iso(),project_id))
            log("project_update", title); flash("تم تحديث المشروع.","success")
            return redirect(url_for("admin_projects"))
    return render_template("admin_project_edit.html", project=project)


@app.post("/admin/project/<int:project_id>/delete")
@admin_required
def admin_project_delete(project_id):
    with db() as conn:
        p=conn.execute("SELECT title FROM projects WHERE id=?",(project_id,)).fetchone()
        conn.execute("DELETE FROM projects WHERE id=?",(project_id,))
    if p: log("project_delete",p["title"])
    flash("تم حذف المشروع.","success")
    return redirect(url_for("admin_projects"))


@app.route("/track", methods=["GET", "POST"])
def track_ticket():
    if request.method == "POST":
        code = request.form.get("ticket_code", "").strip().upper()
        email = request.form.get("email", "").strip().lower()
        with db() as conn:
            ticket = conn.execute("SELECT access_token FROM tickets WHERE upper(ticket_code)=? AND lower(email)=?", (code, email)).fetchone()
        if ticket:
            return redirect(url_for("customer_ticket", token=ticket["access_token"]))
        flash("لم يتم العثور على تذكرة مطابقة. تحقق من الرقم والبريد.", "error")
    return render_template("track_ticket.html")


@app.route("/admin/quick-replies", methods=["GET", "POST"])
@admin_required
def admin_quick_replies():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        if len(title) < 2 or len(body) < 5:
            flash("أدخل عنوانًا ونصًا واضحين.", "error")
        else:
            with db() as conn:
                conn.execute("INSERT INTO quick_replies(title,body,created_at) VALUES(?,?,?)", (title, body, now_iso()))
            log("quick_reply_create", title)
            flash("تمت إضافة الرد السريع.", "success")
            return redirect(url_for("admin_quick_replies"))
    with db() as conn:
        rows = conn.execute("SELECT * FROM quick_replies ORDER BY id DESC").fetchall()
    return render_template("admin_quick_replies.html", rows=rows)


@app.post("/admin/quick-replies/<int:item_id>/delete")
@admin_required
def admin_quick_reply_delete(item_id):
    with db() as conn:
        row = conn.execute("SELECT title FROM quick_replies WHERE id=?", (item_id,)).fetchone()
        conn.execute("DELETE FROM quick_replies WHERE id=?", (item_id,))
    if row: log("quick_reply_delete", row["title"])
    flash("تم حذف الرد السريع.", "success")
    return redirect(url_for("admin_quick_replies"))


@app.get("/manifest.webmanifest")
def manifest():
    data = {
        "name": get_settings().get("site_name", "Hisham Security Platform"),
        "short_name": "HSP",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#02060b",
        "theme_color": get_settings().get("accent_color", "#00a9ff"),
        "icons": [{"src": url_for("static", filename="assets/logo.jpg"), "sizes": "512x512", "type": "image/jpeg"}]
    }
    return jsonify(data)


@app.get("/service-worker.js")
def service_worker():
    js = """const CACHE='hsp-v10';const ASSETS=['/','/static/style.css','/static/script.js','/static/assets/logo.jpg','/static/assets/cover.jpg'];self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS))));self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k))))));self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)))})"""
    return Response(js, mimetype="application/javascript")


init_db()

@app.get("/privacy")
def privacy():
    return render_template("privacy.html")


@app.get("/terms")
def terms():
    return render_template("terms.html")


@app.get("/health")
def health():
    try:
        with db() as conn:
            conn.execute("SELECT 1").fetchone()
        return jsonify({"status": "ok", "time": now_iso()}), 200
    except sqlite3.Error:
        return jsonify({"status": "error"}), 503


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message="الطلب غير صالح أو انتهت جلسة النموذج."), 400


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="الصفحة المطلوبة غير موجودة."), 404


@app.errorhandler(413)
def too_large(error):
    return render_template("error.html", code=413, message="حجم الملف أكبر من الحد المسموح."), 413


@app.errorhandler(429)
def too_many(error):
    return render_template("error.html", code=429, message="طلبات كثيرة خلال وقت قصير. حاول لاحقًا."), 429


@app.errorhandler(500)
def server_error(error):
    return render_template("error.html", code=500, message="حدث خطأ داخلي. تم تسجيل المشكلة."), 500

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
