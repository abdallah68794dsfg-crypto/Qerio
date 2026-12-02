import os, sqlite3, secrets, hashlib, requests
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
import jwt

DB_PATH = os.getenv("DATABASE_PATH", "qureo.db")
JWT_SECRET = os.getenv("JWT_SECRET", "CHANGE_THIS_SECRET_BEFORE_DEPLOY")
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").lower()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
QUREO_SESSIONS = {}
app = FastAPI(title="QUREO API", version="1.0.0")
bearer = HTTPBearer(auto_error=False)

def db():
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row; return c
def now(): return datetime.now(timezone.utc).isoformat()
def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()
    return salt + "$" + digest
def verify_password(password, stored):
    try:
        salt, expected = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()
        return secrets.compare_digest(actual, expected)
    except ValueError: return False
def init_db():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,is_admin INTEGER NOT NULL DEFAULT 0,points INTEGER NOT NULL DEFAULT 0,banned INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL)")
        columns = {row["name"] for row in c.execute("PRAGMA table_info(users)").fetchall()}
        if "banned" not in columns:
            c.execute("ALTER TABLE users ADD COLUMN banned INTEGER NOT NULL DEFAULT 0")
        c.execute("CREATE TABLE IF NOT EXISTS codes(code TEXT PRIMARY KEY,points INTEGER NOT NULL,max_uses INTEGER NOT NULL,used_count INTEGER NOT NULL DEFAULT 0,expires_at TEXT NOT NULL,created_by INTEGER NOT NULL,created_at TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS redemptions(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,code TEXT NOT NULL,redeemed_at TEXT NOT NULL,UNIQUE(user_id,code))")
        c.execute("CREATE TABLE IF NOT EXISTS sessions(session_id TEXT PRIMARY KEY,user_id INTEGER NOT NULL,device_id TEXT NOT NULL,ip TEXT NOT NULL DEFAULT '',state TEXT NOT NULL DEFAULT 'READY',course TEXT NOT NULL DEFAULT '',progress INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL,kicked INTEGER NOT NULL DEFAULT 0)")
        if ADMIN_EMAIL and ADMIN_PASSWORD:
            admin = c.execute("SELECT id FROM users WHERE email=?", (ADMIN_EMAIL,)).fetchone()
            if not admin:
                c.execute("INSERT INTO users(email,password_hash,is_admin,created_at) VALUES(?,?,1,?)", (ADMIN_EMAIL,hash_password(ADMIN_PASSWORD),now()))
            else:
                c.execute("UPDATE users SET is_admin=1 WHERE email=?", (ADMIN_EMAIL,))
def token_for(user):
    return jwt.encode({"sub":str(user["id"]),"exp":datetime.now(timezone.utc)+timedelta(days=7)},JWT_SECRET,algorithm="HS256")
def current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not credentials: raise HTTPException(401,"يلزم تسجيل الدخول")
    try: uid=int(jwt.decode(credentials.credentials,JWT_SECRET,algorithms=["HS256"])["sub"])
    except Exception: raise HTTPException(401,"جلسة غير صالحة")
    with db() as c: user=c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user: raise HTTPException(401,"الحساب غير موجود")
    if user["banned"] and not user["is_admin"]:
        raise HTTPException(403,"تم إيقاف هذا الحساب بواسطة الإدارة")
    return user
def admin_user(user=Depends(current_user)):
    if not user["is_admin"]: raise HTTPException(403,"هذه الميزة للأدمن فقط")
    return user

class RegisterBody(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8,max_length=128)
class LoginBody(BaseModel):
    email: EmailStr
    password: str
class RedeemBody(BaseModel):
    code: str = Field(min_length=3,max_length=64)
class CreateCodeBody(BaseModel):
    points: int = Field(ge=1,le=100000)
    max_uses: int = Field(ge=1,le=100000)
    hours: int = Field(ge=1,le=8760)

@app.on_event("startup")
def startup():
    if JWT_SECRET == "CHANGE_THIS_SECRET_BEFORE_DEPLOY": print("WARNING: configure JWT_SECRET")
    init_db()
@app.get("/")
def health(): return {"app":"QUREO API","status":"online"}
@app.post("/auth/register")
def register(body:RegisterBody):
    with db() as c:
        try: c.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",(body.email.lower(),hash_password(body.password),now()))
        except sqlite3.IntegrityError: raise HTTPException(409,"البريد مسجل بالفعل")
        user=c.execute("SELECT * FROM users WHERE email=?",(body.email.lower(),)).fetchone()
    return {"access_token":token_for(user),"token_type":"bearer","is_admin":False,"email":user["email"],"points":user["points"]}
@app.post("/auth/login")
def login(body:LoginBody):
    with db() as c: user=c.execute("SELECT * FROM users WHERE email=?",(body.email.lower(),)).fetchone()
    if not user or not verify_password(body.password,user["password_hash"]): raise HTTPException(401,"بيانات الدخول غير صحيحة")
    if user["banned"] and not user["is_admin"]: raise HTTPException(403,"تم إيقاف هذا الحساب بواسطة الإدارة")
    return {"access_token":token_for(user),"token_type":"bearer","is_admin":bool(user["is_admin"]),"email":user["email"],"points":user["points"]}
@app.get("/me")
def me(user=Depends(current_user)): return {"email":user["email"],"is_admin":bool(user["is_admin"]),"points":user["points"]}
@app.post("/redeem")
def redeem(body:RedeemBody,user=Depends(current_user)):
    code=body.code.strip().upper()
    with db() as c:
        item=c.execute("SELECT * FROM codes WHERE code=?",(code,)).fetchone()
        if not item: raise HTTPException(404,"الكود غير صحيح")
        if datetime.fromisoformat(item["expires_at"]) <= datetime.now(timezone.utc): raise HTTPException(410,"انتهت صلاحية الكود")
        if item["used_count"] >= item["max_uses"]: raise HTTPException(409,"اكتمل عدد استخدامات الكود")
        try: c.execute("INSERT INTO redemptions(user_id,code,redeemed_at) VALUES(?,?,?)",(user["id"],code,now()))
        except sqlite3.IntegrityError: raise HTTPException(409,"سبق لك استخدام هذا الكود")
        c.execute("UPDATE codes SET used_count=used_count+1 WHERE code=?",(code,))
        c.execute("UPDATE users SET points=points+? WHERE id=?",(item["points"],user["id"]))
        points=c.execute("SELECT points FROM users WHERE id=?",(user["id"],)).fetchone()["points"]
    return {"message":"تم تفعيل الكود بنجاح","added_points":item["points"],"points":points}
@app.post("/admin/codes")
def create_code(body:CreateCodeBody,user=Depends(admin_user)):
    code="QUR-"+secrets.token_hex(5).upper()
    expires=(datetime.now(timezone.utc)+timedelta(hours=body.hours)).isoformat()
    with db() as c: c.execute("INSERT INTO codes(code,points,max_uses,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?)",(code,body.points,body.max_uses,expires,user["id"],now()))
    return {"code":code,"points":body.points,"max_uses":body.max_uses,"expires_at":expires}
@app.get("/admin/codes")
def list_codes(user=Depends(admin_user)):
    with db() as c: rows=c.execute("SELECT code,points,max_uses,used_count,expires_at FROM codes ORDER BY created_at DESC LIMIT 100").fetchall()
    return [dict(x) for x in rows]
@app.get("/admin/users")
def list_users(user=Depends(admin_user)):
    with db() as c: rows=c.execute("SELECT id,email,is_admin,points,banned,created_at FROM users ORDER BY id DESC LIMIT 200").fetchall()
    return [dict(x) for x in rows]

@app.post("/admin/users/{user_id}/ban")
def toggle_user_ban(user_id: int, user=Depends(admin_user)):
    if user_id == user["id"]:
        raise HTTPException(400, "لا يمكنك حظر حسابك الحالي")
    with db() as c:
        target = c.execute("SELECT id,is_admin,banned FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "المستخدم غير موجود")
        if target["is_admin"]:
            raise HTTPException(403, "لا يمكن حظر حساب مدير")
        new_state = 0 if target["banned"] else 1
        c.execute("UPDATE users SET banned=? WHERE id=?", (new_state, user_id))
    return {"message": "تم حظر المستخدم" if new_state else "تم فك حظر المستخدم", "banned": bool(new_state)}



class LearningLinkBody(BaseModel):
    student_id: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=1, max_length=128)

class QureoClient:
    BASE = "https://me-tp.qureo.education/api/study"
    LOGIN = "https://me-portal.qureo.education/oauth2/password-login"
    USERINFO = "https://me-portal.qureo.education/oauth2/userinfo"

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36",
            "Content-Type": "application/json",
            "Origin": "https://me-portal.qureo.education",
            "Referer": "https://me-portal.qureo.education/login",
            "Accept-Language": "ar,en-US;q=0.9,en;q=0.8",
        })
        self.userinfo = {}
        self.courses = []

    def login(self, student_id: str, password: str):
        response = self.session.post(
            self.LOGIN,
            json={"student_id": student_id, "password": password},
            allow_redirects=False,
            timeout=20,
        )
        if response.status_code not in (200, 302):
            raise HTTPException(401, "تعذر تسجيل الدخول إلى الحساب التعليمي")
        profile = self.session.get(self.USERINFO, timeout=20)
        profile.raise_for_status()
        self.userinfo = profile.json()
        if not self.userinfo.get("id"):
            raise HTTPException(401, "بيانات الحساب غير صحيحة أو الملف الشخصي غير متاح")
        available = self.userinfo.get("available_courses") or []
        self.courses = [
            course for course in available
            if "trial" not in str(course.get("course_code", "")).lower()
            and "trial" not in str(course.get("content_id", "")).lower()
        ] or available
        return self.userinfo

@app.post("/learning/link")
def link_learning_account(body: LearningLinkBody, user=Depends(current_user)):
    client = QureoClient()
    client.login(body.student_id.strip(), body.password)
    QUREO_SESSIONS[user["id"]] = client
    profile = client.userinfo
    return {
        "message": "تم ربط الحساب التعليمي بنجاح",
        "student_name": profile.get("name", ""),
        "student_id": body.student_id,
        "courses": [
            {
                "name": item.get("name") or item.get("title") or item.get("course_code") or "مادة",
                "course_code": item.get("course_code", ""),
                "content_id": item.get("content_id", ""),
            } for item in client.courses
        ],
    }

@app.get("/learning/courses")
def learning_courses(user=Depends(current_user)):
    client = QUREO_SESSIONS.get(user["id"])
    if not client:
        raise HTTPException(404, "اربط حسابك التعليمي أولاً")
    return [
        {
            "name": item.get("name") or item.get("title") or item.get("course_code") or "مادة",
            "course_code": item.get("course_code", ""),
            "content_id": item.get("content_id", ""),
        } for item in client.courses
    ]

@app.delete("/learning/link")
def unlink_learning_account(user=Depends(current_user)):
    QUREO_SESSIONS.pop(user["id"], None)
    return {"message": "تم فك ربط الحساب التعليمي"}


class SessionHeartbeat(BaseModel):
    device_id: str = Field(min_length=3, max_length=128)
    course: str = Field(default='—', max_length=160)
    progress: int = Field(default=0, ge=0, le=100)

@app.post('/sessions/heartbeat')
def session_heartbeat(body: SessionHeartbeat, request: Request, user=Depends(current_user)):
    session_id = secrets.token_hex(6)
    with db() as c:
        row = c.execute(
            "SELECT session_id,kicked FROM sessions WHERE user_id=? AND device_id=? ORDER BY last_seen DESC LIMIT 1",
            (user["id"], body.device_id),
        ).fetchone()
        if row and row["kicked"]:
            c.execute("DELETE FROM sessions WHERE session_id=?", (row["session_id"],))
            return {"kicked": True, "message": "تم فصل الجلسة بواسطة الإدارة"}
        if row:
            session_id = row["session_id"]
            c.execute(
                "UPDATE sessions SET course=?,progress=?,state='ACTIVE',last_seen=? WHERE session_id=?",
                (body.course, body.progress, now(), session_id),
            )
        else:
            c.execute(
                "INSERT INTO sessions(session_id,user_id,device_id,ip,state,course,progress,last_seen) VALUES(?,?,?,?,?,?,?,?)",
                (session_id, user["id"], body.device_id,
                 (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
                  or (request.client.host if request.client else "")),
                 "ACTIVE", body.course, body.progress, now()),
            )
    return {"session_id": session_id, "state": "ACTIVE"}

@app.get("/admin/sessions")
def admin_sessions(user=Depends(admin_user)):
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=75)).isoformat()
    with db() as c:
        rows = c.execute(
            """SELECT s.session_id,s.device_id,s.ip,s.state,s.course,s.progress,s.last_seen,u.email
            FROM sessions s JOIN users u ON u.id=s.user_id
            WHERE s.kicked=0 AND s.last_seen>=?
            ORDER BY s.last_seen DESC LIMIT 250""",
            (cutoff,),
        ).fetchall()
    return [dict(x) for x in rows]

@app.post('/admin/sessions/{session_id}/kick')
def kick_session(session_id: str, user=Depends(admin_user)):
    with db() as c:
        cur=c.execute("UPDATE sessions SET kicked=1,state='KICKED' WHERE session_id=?",(session_id,))
        if cur.rowcount == 0: raise HTTPException(404,'الجلسة غير موجودة')
    return {'message':'تم إرسال أمر فصل الجلسة','session_id':session_id}
