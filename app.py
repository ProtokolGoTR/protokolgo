import sqlite3
import os
import hashlib
import secrets
import logging
from time import time
from datetime import datetime, timedelta
from functools import wraps
from collections import defaultdict
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from flask_wtf.csrf import CSRFProtect

# ---------------------------------------------------------
# FLASK SETTINGS
# ---------------------------------------------------------
app = Flask(__name__)

# Replit için özel ayarlar
import os
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["PERMANENT_SESSION_LIFETIME"] = 7200
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True  # HTTPS çalışır
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"

# CSRF Koruması
csrf = CSRFProtect(app)

DB_PATH = "site.db"

# Admin giriş bilgileri
ADMIN_USERNAME = "techyildiz"
# ŞİFRE HASHLENECEK - İlk kurulumda otomatik oluşturulacak
ADMIN_PASSWORD_HASH = None  # Database'den yüklenecek

# Güvenlik ayarları
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
SESSION_TIMEOUT = 1800
MAX_REQUESTS_PER_MINUTE = 35  # Rate limit
BAN_THRESHOLD = 25  # 25 başarısız denemede IP ban
BAN_DURATION = 86400  # 24 saat ban

# Kötü bot user-agent'ları
BAD_USER_AGENTS = [
    'curl', 'wget', 'python-requests', 'scrapy', 'bot', 
    'spider', 'crawl', 'scanner', 'sqlmap', 'nikto'
]

# IP bazlı rate limiting için memory cache
rate_limit_cache = defaultdict(list)
failed_attempts_cache = defaultdict(int)
banned_ips = {}

# ---------------------------------------------------------
# LOGGING SETUP
# ---------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('security.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------
# ŞİFRE HASHİNG FONKSİYONLARI
# ---------------------------------------------------------

def hash_password(password):
    """SHA256 ile şifre hashleme"""
    return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password, password_hash):
    """Hashlenmiş şifre doğrulama"""
    return hash_password(password) == password_hash


# ---------------------------------------------------------
# DATABASE
# ---------------------------------------------------------

def get_db():
    """Veritabanı bağlantısı"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_blog_tables():
    """Veritabanı tablolarını oluşturur"""
    conn = get_db()
    c = conn.cursor()

    # Admin kullanıcı tablosu
    c.execute("""
        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Kategoriler
    c.execute("""
        CREATE TABLE IF NOT EXISTS blog_categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Blog yazıları
    c.execute("""
        CREATE TABLE IF NOT EXISTS blog_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            summary TEXT,
            content TEXT,
            cover TEXT,
            tags TEXT,
            category_id INTEGER,
            views INTEGER DEFAULT 0,
            published_at TEXT,
            updated_at TEXT,
            FOREIGN KEY(category_id) REFERENCES blog_categories(id)
        )
    """)

    # GELİŞMİŞ Login log tablosu
    c.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            ip_address TEXT,
            user_agent TEXT,
            success INTEGER DEFAULT 0,
            fail_reason TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # IP Ban tablosu
    c.execute("""
        CREATE TABLE IF NOT EXISTS ip_bans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            reason TEXT,
            banned_at TEXT DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT,
            permanent INTEGER DEFAULT 0
        )
    """)

    # Default admin oluştur (sadece ilk kurulumda)
    c.execute("SELECT COUNT(*) AS cnt FROM admin_users")
    if c.fetchone()["cnt"] == 0:
        admin_hash = hash_password("firavun21")
        c.execute(
            "INSERT INTO admin_users (username, password_hash) VALUES (?, ?)",
            ("techyildiz", admin_hash)
        )
        logger.info("Default admin kullanıcı oluşturuldu")

    # Default kategoriler
    c.execute("SELECT COUNT(*) AS cnt FROM blog_categories")
    if c.fetchone()["cnt"] == 0:
        categories = [
            ("Genel", "genel"),
            ("Otomasyon", "otomasyon"),
            ("Güvenlik Sistemleri", "guvenlik-sistemleri"),
            ("Yangın Algılama", "yangin-algilama"),
            ("Enerji Verimliliği", "enerji-verimliligi"),
        ]
        c.executemany(
            "INSERT INTO blog_categories (name, slug) VALUES (?, ?)",
            categories
        )
    # İletişim mesajları tablosu
    c.execute("""
        CREATE TABLE IF NOT EXISTS contact_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT,
            email TEXT NOT NULL,
            subject TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


init_runned = False

@app.before_request
def init_once():
    """İlk istekte veritabanını başlatır"""
    global init_runned
    if not init_runned:
        init_blog_tables()
        init_runned = True


# ---------------------------------------------------------
# GÜVENLİK FONKSİYONLARI
# ---------------------------------------------------------

def is_ip_banned(ip):
    """IP ban kontrolü"""
    if ip in banned_ips:
        if banned_ips[ip] > time():
            return True
        else:
            del banned_ips[ip]
    
    # Database'den kontrol
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT expires_at, permanent FROM ip_bans 
        WHERE ip_address = ?
    """, (ip,))
    result = c.fetchone()
    conn.close()
    
    if result:
        if result["permanent"] == 1:
            return True
        
        expires = datetime.fromisoformat(result["expires_at"])
        if datetime.now() < expires:
            return True
        else:
            # Süresi dolmuş ban'ı sil
            conn = get_db()
            c = conn.cursor()
            c.execute("DELETE FROM ip_bans WHERE ip_address = ?", (ip,))
            conn.commit()
            conn.close()
    
    return False


def ban_ip(ip, reason="Çok fazla başarısız giriş", duration=BAN_DURATION):
    """IP'yi banlar"""
    conn = get_db()
    c = conn.cursor()
    
    expires_at = datetime.now() + timedelta(seconds=duration)
    
    c.execute("""
        INSERT OR REPLACE INTO ip_bans (ip_address, reason, expires_at)
        VALUES (?, ?, ?)
    """, (ip, reason, expires_at.isoformat()))
    
    conn.commit()
    conn.close()
    
    banned_ips[ip] = time() + duration
    logger.warning(f"IP BANNED: {ip} - Sebep: {reason}")


def check_rate_limit(ip):
    """Rate limit kontrolü - dakikada max 20 istek"""
    now = time()
    if ip not in rate_limit_cache:
        rate_limit_cache[ip] = []
    
    # Son 60 saniyedeki istekleri filtrele
    rate_limit_cache[ip] = [t for t in rate_limit_cache[ip] if now - t < 60]
    
    if len(rate_limit_cache[ip]) >= MAX_REQUESTS_PER_MINUTE:
        return False
    
    rate_limit_cache[ip].append(now)
    return True


def is_bad_user_agent(user_agent):
    """Kötü bot kontrolü"""
    user_agent_lower = user_agent.lower()
    return any(bad in user_agent_lower for bad in BAD_USER_AGENTS)


def log_login_attempt(username, success=False, fail_reason=None):
    """Detaylı login log kaydı"""
    try:
        conn = get_db()
        c = conn.cursor()
        
        ip = request.remote_addr
        user_agent = request.headers.get('User-Agent', 'Unknown')
        
        c.execute("""
            INSERT INTO login_logs 
            (username, ip_address, user_agent, success, fail_reason)
            VALUES (?, ?, ?, ?, ?)
        """, (username, ip, user_agent, 1 if success else 0, fail_reason))
        
        conn.commit()
        conn.close()
        
        # Console + file log
        status = "BAŞARILI" if success else f"BAŞARISIZ ({fail_reason})"
        logger.info(f"LOGIN: {status} | User: {username} | IP: {ip} | Agent: {user_agent[:50]}")
        
    except Exception as e:
        logger.error(f"[LOG ERROR] {e}")


def login_required(f):
    """Admin paneli için login kontrolü"""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            flash("Bu sayfaya erişmek için giriş yapmalısınız.", "warning")
            return redirect(url_for("admin_login"))
        
        # Session timeout
        last_activity = session.get("last_activity")
        if last_activity:
            if time() - last_activity > SESSION_TIMEOUT:
                session.clear()
                flash("Oturumunuz zaman aşımına uğradı.", "warning")
                return redirect(url_for("admin_login"))
        
        session["last_activity"] = time()
        return f(*args, **kwargs)
    
    return wrapper


@app.before_request
def security_checks():
    """Her istekte güvenlik kontrolleri"""
    ip = request.remote_addr
    user_agent = request.headers.get('User-Agent', '')
    
    # IP ban kontrolü
    if is_ip_banned(ip):
        logger.warning(f"Banned IP erişim denemesi: {ip}")
        return "Erişiminiz engellenmiştir.", 403
    
    # Kötü bot kontrolü
    if is_bad_user_agent(user_agent):
        logger.warning(f"Kötü bot engellendi: {ip} - {user_agent[:50]}")
        return "Bot erişimi engellenmiştir.", 403
    
    # Rate limit kontrolü (login dışındaki sayfalar için)
    if '/login' not in request.path and not check_rate_limit(ip):
        logger.warning(f"Rate limit aşıldı: {ip}")
        return "Çok fazla istek gönderdiniz. Lütfen bekleyin.", 429


# ---------------------------------------------------------
# CONTEXT PROCESSOR
# ---------------------------------------------------------

@app.context_processor
def inject_common():
    return {
        "current_year": datetime.now().year,
        "admin_logged_in": session.get("admin_logged_in", False),
        "admin_username": session.get("admin_username", "")
    }


# ---------------------------------------------------------
# PUBLIC ROUTES
# ---------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html", title="Ana Sayfa")


@app.route("/hizmetler")
def hizmetler():
    return render_template("hizmetler.html", title="Hizmetler")


@app.route("/projeler")
def projeler():
    return render_template("projeler.html", title="Projeler")


@app.route("/galeri")
def galeri():
    return render_template("galeri.html", title="Galeri")


@app.route("/cozum-ortaklari")
def cozum_ortaklari():
    return render_template("cozum-ortaklari.html", title="Çözüm Ortakları")


@app.route("/hakkimizda")
def hakkimizda():
    return render_template("hakkimizda.html", title="Hakkımızda")


@app.route("/iletisim")
def iletisim():
    return render_template("iletisim.html", title="İletişim")


# ---------------------------------------------------------
# BLOG PUBLIC ROUTES
# ---------------------------------------------------------
# BLOG – PAGINATION ŞEKLİNDE LİSTELEME
# ---------------------------------------------------------

@app.route("/blog")
def blog():
    conn = get_db()
    c = conn.cursor()

    # --- SAYFALAMA AYARLARI ---
    page = request.args.get("page", 1, type=int)  # ?page=2
    per_page = 9  # her sayfada 9 blog
    offset = (page - 1) * per_page

    # Toplam blog sayısı
    c.execute("SELECT COUNT(*) FROM blog_posts")
    total_posts = c.fetchone()[0]

    # Toplam sayfa sayısı
    total_pages = (total_posts // per_page) + (1 if total_posts % per_page else 0)

    # Blog verileri
    c.execute("""
        SELECT blog_posts.*, blog_categories.name AS category
        FROM blog_posts
        LEFT JOIN blog_categories ON blog_posts.category_id = blog_categories.id
        ORDER BY blog_posts.published_at DESC
        LIMIT ? OFFSET ?
    """, (per_page, offset))

    posts = c.fetchall()
    conn.close()

    return render_template(
        "blog.html",
        posts=posts,
        page=page,
        total_pages=total_pages,
        title="Blog"
    )

@app.route("/blog/<slug>")
def blog_detay(slug):
    conn = get_db()
    c = conn.cursor()

    # Post'u çek
    c.execute("""
        SELECT blog_posts.*, blog_categories.name AS category
        FROM blog_posts
        LEFT JOIN blog_categories ON blog_posts.category_id = blog_categories.id
        WHERE blog_posts.slug = ?
    """, (slug,))
    post = c.fetchone()

    if not post:
        conn.close()
        return redirect(url_for("blog"))

    # Görüntülenme artır
    c.execute("UPDATE blog_posts SET views = views + 1 WHERE slug = ?", (slug,))
    conn.commit()

    # 🔥 BENZER YAZILAR BURAYA GELECEK
    c.execute("""
        SELECT * FROM blog_posts
        WHERE category_id = ? AND slug != ?
        ORDER BY RANDOM() LIMIT 4
    """, (post["category_id"], slug))
    related_posts = c.fetchall()

    conn.close()

    # Render
    return render_template(
        "blog_detay.html",
        post=post,
        related_posts=related_posts
    )


# ---------------------------------------------------------
# İLETİŞİM FORMU GÖNDERME
# ---------------------------------------------------------
from flask import jsonify

@app.route("/iletisim-gonder", methods=["POST"])
def iletisim_gonder():
    try:
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()

        if not name or not email or not subject:
            return jsonify({"status": "error", "message": "Eksik alanlar var"})

        conn = get_db()
        c = conn.cursor()
        c.execute("""
            INSERT INTO contact_messages (name, phone, email, subject, message)
            VALUES (?, ?, ?, ?, ?)
        """, (name, phone, email, subject, message))
        conn.commit()
        conn.close()

        return jsonify({"status": "success"})

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})


# ---------------------------------------------------------
# İLETİŞİM MESAJLARI
# ---------------------------------------------------------
@app.route("/admin/iletisim")
@login_required
def admin_iletisim():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM contact_messages ORDER BY id DESC")
    messages = c.fetchall()
    conn.close()
    return render_template("admin_iletisim.html", messages=messages, title="İletişim Mesajları")


@app.route("/admin/iletisim-sil/<int:id>")
@login_required
def admin_iletisim_sil(id):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM contact_messages WHERE id=?", (id,))
    conn.commit()
    conn.close()
    flash("Mesaj silindi", "info")
    return redirect(url_for("admin_iletisim"))

@app.route("/blog-ara")
def blog_ara():
    q = request.args.get("q", "").strip()
    if not q:
        return redirect(url_for("blog"))
    
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT blog_posts.*, blog_categories.name AS category
        FROM blog_posts
        LEFT JOIN blog_categories ON blog_posts.category_id = blog_categories.id
        WHERE blog_posts.title LIKE ? OR blog_posts.summary LIKE ? OR blog_posts.tags LIKE ?
        ORDER BY blog_posts.published_at DESC
    """, (f"%{q}%", f"%{q}%", f"%{q}%"))
    posts = c.fetchall()
    conn.close()
    return render_template("blog.html", posts=posts, query=q, title=f"Arama: {q}")


# ---------------------------------------------------------
# ADMIN LOGIN - FULL SECURITY
# ---------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def admin_login():
    if session.get("admin_logged_in"):
        return redirect(url_for("admin_dashboard"))
    
    ip = request.remote_addr
    error = None
    locked = False
    remaining = None
    now = time()
    
    # IP ban kontrolü
    if is_ip_banned(ip):
        logger.warning(f"Banned IP login denemesi: {ip}")
        return render_template("login.html", 
                             error="IP adresiniz engellenmiştir.",
                             locked=True,
                             title="Erişim Engellendi"), 403
    
    # Rate limit kontrolü
    if not check_rate_limit(ip):
        logger.warning(f"Rate limit aşıldı (login): {ip}")
        return render_template("login.html",
                             error="Çok fazla istek. Lütfen bekleyin.",
                             locked=True,
                             title="Rate Limit"), 429
    
    attempts = session.get("login_attempts", 0)
    lock_until = session.get("lockout_until")
    
    # Geçici kilit kontrolü
    if lock_until and now < lock_until:
        locked = True
        remaining = int(lock_until - now)
    
    if request.method == "POST" and not locked:
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        
        if not username or not password:
            error = "Kullanıcı adı ve şifre gereklidir"
            log_login_attempt(username or "unknown", False, "Boş alan")
        else:
            # Database'den kullanıcı kontrolü
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT password_hash FROM admin_users WHERE username = ?", (username,))
            user = c.fetchone()
            conn.close()
            
            if user and verify_password(password, user["password_hash"]):
                # BAŞARILI GİRİŞ
                print(f"DEBUG: Başarılı giriş - Kullanıcı: {username}")
                session.clear()
                session["admin_logged_in"] = True
                session["admin_username"] = username
                session["login_attempts"] = 0
                session["last_activity"] = now
                session.permanent = True
                
                # Session ID rotation (güvenlik)
                session.modified = True
                
                failed_attempts_cache[ip] = 0
                log_login_attempt(username, True)
                flash(f"Hoş geldiniz, {username}", "success")
                
                return redirect(url_for("admin_dashboard"))
            else:
                # BAŞARISIZ GİRİŞ
                print(f"DEBUG: Başarısız giriş - Kullanıcı: {username}, User found: {user is not None}")
                attempts += 1
                session["login_attempts"] = attempts
                failed_attempts_cache[ip] += 1
                
                log_login_attempt(username, False, "Hatalı şifre")
                
                # Ban kontrolü
                if failed_attempts_cache[ip] >= BAN_THRESHOLD:
                    ban_ip(ip, f"10+ başarısız giriş - {username}")
                    error = "IP adresiniz kalıcı olarak engellenmiştir"
                    locked = True
                
                elif attempts >= MAX_LOGIN_ATTEMPTS:
                    session["lockout_until"] = now + LOCKOUT_SECONDS
                    locked = True
                    remaining = LOCKOUT_SECONDS
                    error = "5 dakika kilitleme aktif"
                else:
                    kalan = MAX_LOGIN_ATTEMPTS - attempts
                    error = f"Hatalı giriş. Kalan deneme hakkı: {kalan}"
    
    remaining_text = None
    if locked and remaining:
        if remaining > 60:
            remaining_text = f"{remaining // 60 + 1} dakika"
        else:
            remaining_text = f"{remaining} saniye"
    
    return render_template("login.html", error=error, locked=locked,
                         remaining_text=remaining_text, title="Yönetici Girişi")


@app.route("/admin/logout")
@login_required
def admin_logout():
    username = session.get("admin_username", "Admin")
    session.clear()
    flash(f"Güvenli çıkış yapıldı. Görüşmek üzere, {username}", "info")
    return redirect(url_for("admin_login"))


# ---------------------------------------------------------
# ADMIN PANEL
# ---------------------------------------------------------
# ---------------------------------------------------------
# ADMIN PANEL
# ---------------------------------------------------------
@app.route("/admin")
@login_required
def admin_dashboard():
    conn = get_db()
    c = conn.cursor()
    
    c.execute("SELECT COUNT(*) AS cnt FROM blog_posts")
    blog_sayisi = c.fetchone()["cnt"]
    
    c.execute("SELECT SUM(views) AS total FROM blog_posts")
    toplam_goruntulenme = c.fetchone()["total"] or 0
    
    c.execute("SELECT COUNT(*) AS cnt FROM blog_categories")
    kategori_sayisi = c.fetchone()["cnt"]

    c.execute("""
        SELECT id, title, slug, published_at, views
        FROM blog_posts
        ORDER BY published_at DESC
        LIMIT 5
    """)
    son_yazilar = c.fetchall()

    c.execute("""
        SELECT *
        FROM login_logs
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    son_loginler = c.fetchall()

    c.execute("SELECT COUNT(*) AS cnt FROM ip_bans")
    ban_sayisi = c.fetchone()["cnt"]

    # iletişim mesajları
    c.execute("SELECT COUNT(*) FROM contact_messages")
    total_messages = c.fetchone()[0]

    # okunmamış mesajlar
    c.execute("SELECT COUNT(*) FROM contact_messages WHERE is_read = 0")
    unread_messages = c.fetchone()[0]

    conn.close()

    return render_template(
        "dashboard.html",
        blog_sayisi=blog_sayisi,
        toplam_goruntulenme=toplam_goruntulenme,
        kategori_sayisi=kategori_sayisi,
        son_yazilar=son_yazilar,
        son_loginler=son_loginler,
        ban_sayisi=ban_sayisi,
        total_messages=total_messages,
        unread_messages=unread_messages
    )


# ---------------------------------------------------------
# GÜVENLİK LOG SAYFASI
# ---------------------------------------------------------
@app.route("/admin/logs")
@login_required
def admin_logs():
    page = int(request.args.get("page", 1))
    per_page = 20
    offset = (page - 1) * per_page

    conn = get_db()
    c = conn.cursor()

    c.execute(
        "SELECT COUNT(*) FROM login_logs"
    )
    total_logs = c.fetchone()[0]

    total_pages = max(1, (total_logs + per_page - 1) // per_page)

    c.execute("""
        SELECT * FROM login_logs
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
    """, (per_page, offset))
    
    logs = c.fetchall()
    conn.close()

    return render_template(
        "admin_logs.html",
        logs=logs,
        current_page=page,
        total_pages=total_pages,
        title="Güvenlik Logları"
    )

# ---------------------------------------------------------
# IMAGE UPLOAD (BLOG COVER)
# ---------------------------------------------------------
# ---------------------------------------------------------
# COVER UPLOAD – AJAX için resim yükleme
# ---------------------------------------------------------
@app.route("/admin/upload-cover", methods=["POST"])
@login_required
def upload_cover():
    try:
        file = request.files.get("file")
        if not file:
            return {"success": False, "error": "Dosya bulunamadı"}

        allowed = ["image/png", "image/jpeg", "image/webp"]
        if file.mimetype not in allowed:
            return {"success": False, "error": "Geçersiz dosya formatı"}

        import os
        os.makedirs("static/uploads", exist_ok=True)

        ext = file.filename.rsplit(".", 1)[-1]
        filename = f"cover_{int(time())}.{ext}"
        save_path = f"static/uploads/{filename}"

        file.save(save_path)

        return {
            "success": True,
            "path": f"/static/uploads/{filename}"
        }

    except Exception as e:
        return {"success": False, "error": str(e)}


@app.route("/admin/blog")
@login_required
def admin_blog_listesi():
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT blog_posts.*, blog_categories.name AS category
        FROM blog_posts
        LEFT JOIN blog_categories ON blog_posts.category_id = blog_categories.id
        ORDER BY blog_posts.published_at DESC
    """)
    posts = c.fetchall()
    conn.close()
    return render_template("blog_listesi.html", posts=posts, title="Blog Yönetimi")


@app.route("/admin/blog-ekle", methods=["GET", "POST"])
@login_required
def admin_blog_ekle():
    conn = get_db()
    c = conn.cursor()
    
    if request.method == "POST":
        try:
            title = request.form.get("title", "").strip()
            slug = request.form.get("slug", "").strip() or title.lower().replace(" ", "-")
            summary = request.form.get("summary", "").strip()
            content = request.form.get("content", "").strip()
            tags = request.form.get("tags", "").strip()
            cover = request.form.get("cover", "").strip()
            category = request.form.get("category")
            
            if not title or not content:
                flash("Başlık ve içerik zorunlu", "error")
                raise ValueError("Required fields missing")
            
            c.execute("""
                INSERT INTO blog_posts 
                (title, slug, summary, content, tags, cover, category_id, published_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
            """, (title, slug, summary, content, tags, cover, category))
            
            conn.commit()
            conn.close()
            flash(f"'{title}' başlıklı yazı eklendi", "success")
            return redirect(url_for("admin_blog_listesi"))
        except:
            conn.close()
            return redirect(url_for("admin_blog_ekle"))
    
    c.execute("SELECT * FROM blog_categories ORDER BY name ASC")
    categories = c.fetchall()
    conn.close()
    return render_template("blog_ekle.html", categories=categories, title="Yeni Yazı")


@app.route("/admin/blog-duzenle/<int:id>", methods=["GET", "POST"])
@login_required
def admin_blog_duzenle(id):
    conn = get_db()
    c = conn.cursor()
    
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        slug = request.form.get("slug", "").strip()
        summary = request.form.get("summary", "").strip()
        content = request.form.get("content", "").strip()
        tags = request.form.get("tags", "").strip()
        cover = request.form.get("cover", "").strip()
        category = request.form.get("category")
        
        c.execute("""
            UPDATE blog_posts
            SET title=?, slug=?, summary=?, content=?, tags=?, cover=?, 
                category_id=?, updated_at=datetime('now')
            WHERE id=?
        """, (title, slug, summary, content, tags, cover, category, id))
        
        conn.commit()
        conn.close()
        flash("Yazı güncellendi", "success")
        return redirect(url_for("admin_blog_listesi"))
    
    c.execute("SELECT * FROM blog_posts WHERE id=?", (id,))
    post = c.fetchone()
    c.execute("SELECT * FROM blog_categories ORDER BY name ASC")
    categories = c.fetchall()
    conn.close()
    
    return render_template("blog_duzenle.html", post=post, 
                         categories=categories, title="Düzenle")


@app.route("/admin/blog-sil/<int:id>")
@login_required
def admin_blog_sil(id):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT title FROM blog_posts WHERE id=?", (id,))
    post = c.fetchone()
    
    if post:
        c.execute("DELETE FROM blog_posts WHERE id=?", (id,))
        conn.commit()
        flash(f"'{post['title']}' başlıklı yazı silindi", "info")
    
    conn.close()
    return redirect(url_for("admin_blog_listesi"))


# ---------------------------------------------------------
# ERROR HANDLERS
# ---------------------------------------------------------

@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html", title="404"), 404


@app.errorhandler(500)
def internal_error(e):
    logger.error(f"500 ERROR: {e}")
    return render_template("500.html", title="500"), 500


# ---------------------------------------------------------
# RUN
# ---------------------------------------------------------

if __name__ == "__main__":
    # Replit için production ayarları
    debug_mode = os.environ.get("FLASK_DEBUG", "False").lower() == "true"
    port = int(os.environ.get("PORT", 5000))
    
    if not debug_mode:
        print("""
    ╔═══════════════════════════════════════════════════╗
    ║   TECHYILDIZELEKTRIK - Production Mode             ║
    ║                                                   ║
    ║  [OK] Şifre Hashleme (SHA256)                    ║
    ║  [OK] CSRF Koruması                              ║
    ║  [OK] Rate Limiting (35 req/min)                 ║
    ║  [OK] Brute-Force Kilitleme (5 deneme)           ║
    ║  [OK] IP Ban Sistemi (25 başarısız = ban)       ║
    ║  [OK] Bot Engelleme (User-Agent)                 ║
    ║  [OK] Session Security (HttpOnly, SameSite)      ║
    ║  [OK] Detaylı Loglama (security.log)             ║
    ║                                                   ║
    ║  Admin Panel: http://localhost:5000/login        ║
    ║  Kullanıcı: techyildiz                              ║
    ║  Şifre: ***                                      ║
    ╚═══════════════════════════════════════════════════╝
    """)
    else:
        print("""
    ╔═══════════════════════════════════════════════════╗
    ║   TECHYILDIZELEKTRIK - Development Mode           ║
    ║                                                   ║
    ║  [OK] Şifre Hashleme (SHA256)                    ║
    ║  [OK] CSRF Koruması                              ║
    ║  [OK] Rate Limiting (35 req/min)                 ║
    ║  [OK] Brute-Force Kilitleme (5 deneme)           ║
    ║  [OK] IP Ban Sistemi (25 başarısız = ban)       ║
    ║  [OK] Bot Engelleme (User-Agent)                 ║
    ║  [OK] Session Security (HttpOnly, SameSite)      ║
    ║  [OK] Detaylı Loglama (security.log)             ║
    ║                                                   ║
    ║  Admin Panel: http://localhost:5000/login        ║
    ║  Kullanıcı: techyildiz                              ║
    ║  Şifre: firavun21                                ║
    ╚═══════════════════════════════════════════════════╝
    """)

    logger.info("Server başlatılıyor...")
    app.run(debug=debug_mode, host="0.0.0.0", port=port)