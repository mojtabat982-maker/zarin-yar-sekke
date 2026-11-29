import os, json, time, hashlib, secrets, hmac, urllib.request, sqlite3, re
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).parent
DATA = Path(os.getenv('DATA_DIR', str(ROOT / 'data'))); DATA.mkdir(parents=True, exist_ok=True)
DB = DATA / 'zarin_yar.sqlite3'
app = FastAPI(title='زرین‌یار سکه', version='1.1.0')

# Lightweight per-process throttling for authentication endpoints. For a public
# production service, add a shared rate limiter (e.g. Redis) at the proxy layer.
AUTH_ATTEMPTS = {}
def throttle(key):
    now = time.time(); items = [t for t in AUTH_ATTEMPTS.get(key, []) if now - t < 600]
    if len(items) >= 10: raise HTTPException(429, 'تلاش‌های زیاد؛ ۱۰ دقیقه بعد دوباره امتحان کنید.')
    items.append(now); AUTH_ATTEMPTS[key] = items
app.mount('/static', StaticFiles(directory=ROOT / 'static'), name='static')

@app.middleware('http')
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    if request.url.scheme == 'https': response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

@contextmanager
def conn():
    c = sqlite3.connect(DB, timeout=20)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()

def init_db():
    with conn() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at INTEGER NOT NULL, FOREIGN KEY(username) REFERENCES users(username))')
        c.execute('CREATE TABLE IF NOT EXISTS user_settings (username TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL, FOREIGN KEY(username) REFERENCES users(username))')
init_db()

def normalize_username(u): return (u or '').strip().lower()
def pw_hash(password, salt): return hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 240000).hex()
def token_hash(t): return hashlib.sha256(t.encode()).hexdigest()
def create_session(username):
    token = secrets.token_urlsafe(48)
    with conn() as c:
        c.execute('INSERT INTO sessions(token_hash,username,expires_at) VALUES(?,?,?)', (token_hash(token), username, int(time.time()) + 60*60*24*30))
    return token

def current_user(authorization):
    if not authorization or not authorization.lower().startswith('bearer '):
        raise HTTPException(401, 'ابتدا وارد حساب شوید.')
    token = authorization.split(' ',1)[1].strip()
    with conn() as c:
        row = c.execute('SELECT username,expires_at FROM sessions WHERE token_hash=?', (token_hash(token),)).fetchone()
        if not row or row['expires_at'] < int(time.time()):
            if row: c.execute('DELETE FROM sessions WHERE token_hash=?', (token_hash(token),))
            raise HTTPException(401, 'نشست شما منقضی شده است؛ دوباره وارد شوید.')
        return row['username']

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=8, max_length=128)
class SettingsPayload(BaseModel):
    settings: dict

@app.get('/')
def home(): return FileResponse(ROOT / 'static' / 'index.html')
@app.get('/api/health')
def health(): return {'ok': True, 'app': 'zarin-yar-sekke'}
@app.post('/api/register')
def register(c: Credentials):
    throttle('register:'+normalize_username(c.username))
    u = normalize_username(c.username)
    if not (3 <= len(u) <= 32) or not all(x.isalnum() or x in '._-' for x in u):
        raise HTTPException(400, 'نام کاربری باید ۳ تا ۳۲ کاراکتر انگلیسی، عدد یا . _ - باشد.')
    salt = secrets.token_hex(16); hashed = pw_hash(c.password, salt)
    try:
        with conn() as db:
            db.execute('INSERT INTO users(username,salt,password_hash,created_at) VALUES(?,?,?,?)', (u,salt,hashed,int(time.time())))
            db.execute('INSERT INTO user_settings(username,data,updated_at) VALUES(?,?,?)', (u,json.dumps({},ensure_ascii=False),int(time.time())))
    except sqlite3.IntegrityError:
        raise HTTPException(409, 'این نام کاربری قبلاً ثبت شده است.')
    return {'ok': True, 'username': u, 'token': create_session(u)}
@app.post('/api/login')
def login(c: Credentials):
    throttle('login:'+normalize_username(c.username))
    u = normalize_username(c.username)
    with conn() as db: row = db.execute('SELECT salt,password_hash FROM users WHERE username=?', (u,)).fetchone()
    if not row or not hmac.compare_digest(row['password_hash'], pw_hash(c.password,row['salt'])):
        raise HTTPException(401, 'نام کاربری یا رمز عبور صحیح نیست.')
    return {'ok': True, 'username': u, 'token': create_session(u)}
@app.get('/api/me')
def me(authorization: str | None = Header(default=None)):
    u=current_user(authorization); return {'ok':True,'username':u}
@app.post('/api/logout')
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.lower().startswith('bearer '):
        with conn() as db: db.execute('DELETE FROM sessions WHERE token_hash=?', (token_hash(authorization.split(' ',1)[1].strip()),))
    return {'ok':True}
@app.get('/api/settings')
def get_settings(authorization: str | None = Header(default=None)):
    u=current_user(authorization)
    with conn() as db: row=db.execute('SELECT data,updated_at FROM user_settings WHERE username=?',(u,)).fetchone()
    return {'settings':json.loads(row['data']) if row else {},'updated_at':row['updated_at'] if row else None}
@app.put('/api/settings')
def put_settings(payload: SettingsPayload, authorization: str | None = Header(default=None)):
    u=current_user(authorization); raw=json.dumps(payload.settings,ensure_ascii=False)
    if len(raw)>200000: raise HTTPException(413,'حجم تنظیمات بیش از حد مجاز است.')
    with conn() as db: db.execute('INSERT INTO user_settings(username,data,updated_at) VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at',(u,raw,int(time.time())))
    return {'ok':True,'updated_at':int(time.time())}
@app.get('/api/price')
def price():
    # نرخ عمومی TGJU: geram18.p به ریال است؛ قیمت مبنا به تومان محاسبه می‌شود.
    # فرمول: (نرخ ریالی / 10) - 50,000 تومان برای هر گرم.
    for host in ('call1.tgju.org','call3.tgju.org'):
        try:
            req=urllib.request.Request('https://'+host+'/ajax.json',headers={'User-Agent':'Mozilla/5.0 ZarinYarSekke/1.1'})
            with urllib.request.urlopen(req,timeout=8) as r: data=json.loads(r.read().decode())
            raw=data.get('current',{}).get('geram18',{}).get('p')
            if raw:
                rial=float(str(raw).replace(',','').replace('٬',''))
                source_toman=round(rial/10)
                base_toman=source_toman-50000
                if base_toman<=0: raise ValueError('invalid gold price')
                return {'price':base_toman,'source_price':source_toman,'deduction':50000,'currency':'Toman','source':'TGJU.org','updated_at':int(time.time())}
        except Exception: pass
    raise HTTPException(503,'دریافت نرخ از TGJU ناموفق بود؛ اتصال یا دسترسی منبع را بررسی کنید.')
