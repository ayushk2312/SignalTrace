"""PostgreSQL persistence for SignalTrace. SQLite is intentionally unsupported."""
import json
import os
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
IS_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
if not IS_POSTGRES:
    raise RuntimeError("PostgreSQL is required. Set DATABASE_URL to a postgres:// or postgresql:// connection string.")
STATUSES = ["New", "Investigating", "Confirmed threat", "False positive", "Resolved"]
_SCHEMA_READY = False
_INIT_LOCK = threading.Lock()


class _Connection:
    """Translate the project's portable placeholders to psycopg placeholders."""
    def __init__(self, raw):
        self.raw = raw

    def execute(self, statement, params=()):
        statement = statement.replace("?", "%s")
        return self.raw.execute(statement, params)

    def __enter__(self):
        self.raw.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        return self.raw.__exit__(exc_type, exc, tb)


def _conn():
    import psycopg
    from psycopg.rows import dict_row
    return _Connection(psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10))


def check_connection():
    with _conn() as c:
        c.execute("SELECT 1")
    return True


def init_db():
    global _SCHEMA_READY
    if _SCHEMA_READY:
        return
    with _INIT_LOCK:
        if _SCHEMA_READY:
            return
        with _conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS scans(
                    id BIGSERIAL PRIMARY KEY, case_id TEXT, timestamp TEXT, source TEXT,
                    sender TEXT, sender_domain TEXT, subject TEXT, score INTEGER, level TEXT,
                    label TEXT, threat_type TEXT, ai_score DOUBLE PRECISION, n_urls INTEGER,
                    n_attach INTEGER, n_indicators INTEGER, result_json TEXT, user_id BIGINT,
                    status TEXT DEFAULT 'New', notes TEXT DEFAULT '')""")
            cols = {r["column_name"] for r in c.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='scans'")}
            if "ai_score" not in cols:
                c.execute("ALTER TABLE scans ADD COLUMN ai_score DOUBLE PRECISION")
            if "status" not in cols:                       # upgrade older databases
                c.execute("ALTER TABLE scans ADD COLUMN status TEXT DEFAULT 'New'")
            if "notes" not in cols:
                c.execute("ALTER TABLE scans ADD COLUMN notes TEXT DEFAULT ''")
            if "user_id" not in cols:
                c.execute("ALTER TABLE scans ADD COLUMN user_id BIGINT")
            c.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_time ON scans(user_id, timestamp DESC)")
            c.execute("""CREATE TABLE IF NOT EXISTS users(
                    id BIGSERIAL PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0, session_version INTEGER NOT NULL DEFAULT 0,
                    display_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)""")
            user_cols = {r["column_name"] for r in c.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='users'")}
            if "session_version" not in user_cols:
                c.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0")
            if "display_name" not in user_cols:
                c.execute("ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''")
            c.execute("""CREATE TABLE IF NOT EXISTS auth_tokens(
                    token_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL, purpose TEXT NOT NULL,
                    expires_at TEXT NOT NULL)""")
            c.execute("""CREATE TABLE IF NOT EXISTS extension_tokens(
                    id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
                    prefix TEXT NOT NULL, created_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)""")
            c.execute("CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_purpose ON auth_tokens(user_id, purpose)")
            c.execute("CREATE INDEX IF NOT EXISTS idx_extension_tokens_user_active ON extension_tokens(user_id, revoked)")
        _SCHEMA_READY = True


def _inserted_id(cursor):
    return cursor.fetchone()["id"]


def create_user(email, password_hash, verified=False, display_name=""):
    init_db()
    from datetime import datetime, timezone
    try:
        with _conn() as c:
            statement = "INSERT INTO users(email,password_hash,verified,display_name,created_at) VALUES(?,?,?,?,?)"
            if IS_POSTGRES:
                statement += " RETURNING id"
            cur = c.execute(statement,
                            (email.strip().lower(), password_hash, int(verified), display_name.strip(), datetime.now(timezone.utc).isoformat()))
            return _inserted_id(cur)
    except Exception as error:
        import psycopg
        if isinstance(error, psycopg.errors.UniqueViolation):
            return None
        raise


def get_user_by_email(email):
    init_db()
    with _conn() as c:
        row = c.execute("SELECT id,email,password_hash,verified,session_version,display_name,created_at FROM users WHERE email=?", (email.strip().lower(),)).fetchone()
    return dict(row) if row else None


def get_user(user_id):
    init_db()
    with _conn() as c:
        row = c.execute("SELECT id,email,verified,session_version,display_name,created_at FROM users WHERE id=?", (int(user_id),)).fetchone()
    return dict(row) if row else None


def update_user_profile(user_id, display_name):
    init_db()
    with _conn() as c:
        c.execute("UPDATE users SET display_name=? WHERE id=?", (display_name.strip(), int(user_id)))
        row = c.execute("SELECT id,email,verified,session_version,display_name,created_at FROM users WHERE id=?", (int(user_id),)).fetchone()
    return dict(row) if row else None


def set_user_password(user_id, password_hash):
    init_db()
    with _conn() as c:
        c.execute("UPDATE users SET password_hash=?,session_version=session_version+1 WHERE id=?", (password_hash, int(user_id)))
        c.execute("UPDATE extension_tokens SET revoked=1 WHERE user_id=?", (int(user_id),))


def set_user_verified(user_id):
    init_db()
    with _conn() as c:
        c.execute("UPDATE users SET verified=1 WHERE id=?", (int(user_id),))


def create_auth_token(user_id, token_hash, purpose, expires_at):
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM auth_tokens WHERE user_id=? AND purpose=?", (int(user_id), purpose))
        c.execute("INSERT INTO auth_tokens(token_hash,user_id,purpose,expires_at) VALUES(?,?,?,?)",
                  (token_hash, int(user_id), purpose, expires_at))


def consume_auth_token(token_hash, purpose):
    init_db()
    with _conn() as c:
        lock_clause = " FOR UPDATE"
        row = c.execute("SELECT user_id,expires_at FROM auth_tokens WHERE token_hash=? AND purpose=?" + lock_clause,
                        (token_hash, purpose)).fetchone()
        if not row:
            return None
        c.execute("DELETE FROM auth_tokens WHERE token_hash=?", (token_hash,))
    from datetime import datetime, timezone
    try:
        if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
            return None
    except ValueError:
        return None
    return int(row["user_id"])


def create_extension_token(user_id, token_hash, prefix):
    init_db()
    from datetime import datetime, timezone
    with _conn() as c:
        statement = "INSERT INTO extension_tokens(user_id,token_hash,prefix,created_at) VALUES(?,?,?,?)"
        statement += " RETURNING id"
        cur = c.execute(statement,
                        (int(user_id), token_hash, prefix, datetime.now(timezone.utc).isoformat()))
        return _inserted_id(cur)


def extension_user(token_hash):
    init_db()
    with _conn() as c:
        row = c.execute("SELECT user_id FROM extension_tokens WHERE token_hash=? AND revoked=0", (token_hash,)).fetchone()
    return int(row["user_id"]) if row else None


def list_extension_tokens(user_id):
    init_db()
    with _conn() as c:
        return [dict(row) for row in c.execute("SELECT id,prefix,created_at FROM extension_tokens WHERE user_id=? AND revoked=0 ORDER BY id DESC", (int(user_id),))]


def revoke_extension_token(token_id, user_id):
    init_db()
    with _conn() as c:
        cur = c.execute("UPDATE extension_tokens SET revoked=1 WHERE id=? AND user_id=? AND revoked=0", (int(token_id), int(user_id)))
        return cur.rowcount > 0


def revoke_all_extension_tokens(user_id):
    init_db()
    with _conn() as c:
        c.execute("UPDATE extension_tokens SET revoked=1 WHERE user_id=?", (int(user_id),))


def delete_user(user_id):
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM scans WHERE user_id=?", (int(user_id),))
        c.execute("DELETE FROM auth_tokens WHERE user_id=?", (int(user_id),))
        c.execute("DELETE FROM extension_tokens WHERE user_id=?", (int(user_id),))
        c.execute("DELETE FROM users WHERE id=?", (int(user_id),))


def save_result(r, user_id):
    init_db()
    fx = r["forensic"]
    with _conn() as c:
        statement = (
            "INSERT INTO scans(case_id,timestamp,source,sender,sender_domain,subject,score,level,"
            "label,threat_type,ai_score,n_urls,n_attach,n_indicators,result_json,user_id) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        )
        statement += " RETURNING id"
        cur = c.execute(
            statement,
            (r["case_id"], r["timestamp"], r["source"], r["sender"]["address"],
             r["sender"]["domain"], r["subject"], r["score"], r["level"], r["label"],
             r["threat_type"], (r.get("ai") or {}).get("risk_score", 0) / 100, len(fx["urls"]),
             len(fx["attachments"]), len(fx["indicators"]), json.dumps(r), int(user_id)))
        return _inserted_id(cur)


COLS = ("id,case_id,timestamp,source,sender,sender_domain,subject,score,level,label,threat_type,"
        "ai_score,n_urls,n_attach,n_indicators,status,notes")


def list_scans(user_id, level=None, q=None, status=None, limit=500):
    init_db()
    sql, args = f"SELECT {COLS} FROM scans WHERE user_id=?", [int(user_id)]
    if level:
        sql += " AND level=?"; args.append(level)
    if status:
        sql += " AND status=?"; args.append(status)
    if q:
        sql += " AND (sender LIKE ? OR subject LIKE ? OR case_id LIKE ? OR threat_type LIKE ?)"
        args += [f"%{q}%"] * 4
    sql += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    args.append(int(limit))
    with _conn() as c:
        return [dict(r) for r in c.execute(sql, args)]


def get_result(db_id, user_id):
    init_db()
    with _conn() as c:
        row = c.execute("SELECT result_json,status,notes FROM scans WHERE id=? AND user_id=?", (int(db_id), int(user_id))).fetchone()
    if not row:
        return None
    r = json.loads(row["result_json"])
    r["db_id"], r["status"], r["notes"] = int(db_id), row["status"] or "New", row["notes"] or ""
    return r


def related_cases(db_id, user_id, limit=5):
    """Find previously stored cases that share concrete forensic indicators."""
    target = get_result(db_id, user_id)
    if not target:
        return []
    target_domain = target.get("sender", {}).get("domain", "").lower()
    target_links = {u.get("registered_domain", "").lower() for u in target["forensic"]["urls"]
                    if u.get("registered_domain") and u.get("risk", 0) >= 15}
    target_hashes = {a.get("sha256", "").lower() for a in target["forensic"]["attachments"]
                     if a.get("sha256") and a.get("verdict") != "Looks normal"}
    matches = []
    for rid, result, status in _all_results(user_id):
        if int(rid) == int(db_id):
            continue
        shared = []
        domain = result.get("sender", {}).get("domain", "").lower()
        if target_domain and domain == target_domain:
            shared.append("Sender domain: " + domain)
        links = {u.get("registered_domain", "").lower() for u in result["forensic"]["urls"]
                 if u.get("registered_domain") and u.get("risk", 0) >= 15}
        shared.extend("Risky link domain: " + item for item in sorted(target_links & links))
        hashes = {a.get("sha256", "").lower() for a in result["forensic"]["attachments"]
                  if a.get("sha256") and a.get("verdict") != "Looks normal"}
        shared.extend("Attachment hash: " + item[:12] + "…" for item in sorted(target_hashes & hashes))
        if shared:
            matches.append({"db_id": int(rid), "case_id": result["case_id"],
                            "subject": result.get("subject", ""),
                            "sender": result.get("sender", {}).get("address", ""),
                            "score": result["score"], "level": result["level"],
                            "status": status or "New", "shared": shared})
    matches.sort(key=lambda item: (len(item["shared"]), item["score"]), reverse=True)
    return matches[:max(1, min(int(limit), 20))]


def update_case(db_id, user_id, status=None, notes=None):
    init_db()
    with _conn() as c:
        if status in STATUSES:
            c.execute("UPDATE scans SET status=? WHERE id=? AND user_id=?", (status, int(db_id), int(user_id)))
        if notes is not None:
            c.execute("UPDATE scans SET notes=? WHERE id=? AND user_id=?", (str(notes)[:2000], int(db_id), int(user_id)))


def clear_all(user_id):
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM scans WHERE user_id=?", (int(user_id),))


def clear_demo(user_id):
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM scans WHERE source='demo data' AND user_id=?", (int(user_id),))


def _all_results(user_id):
    with _conn() as c:
        for row in c.execute("SELECT id,result_json,status FROM scans WHERE user_id=?", (int(user_id),)):
            yield row["id"], json.loads(row["result_json"]), row["status"]


# ------------------------------------------------------------------ statistics
def stats(user_id, days=14):
    init_db()
    rows = list_scans(user_id=user_id, limit=100000)
    total = len(rows)
    lv = Counter(r["level"] for r in rows)
    today = datetime.now(timezone.utc).date()
    day_keys = [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    tl = {d: {"High": 0, "Medium": 0, "Low": 0} for d in day_keys}
    risk_days = {d: [] for d in day_keys}
    for r in rows:
        d = str(r["timestamp"])[:10]
        if d in tl:
            tl[d][r["level"]] += 1
            risk_days[d].append(r["score"])

    hist = [0] * 10
    for r in rows:
        hist[min(9, r["score"] // 10)] += 1

    types = Counter(r["threat_type"] for r in rows if r["level"] != "Low")
    sender_dom = Counter(r["sender_domain"] for r in rows if r["level"] != "Low" and r["sender_domain"])
    link_dom, cat_pts, att_flagged, auth_fail = Counter(), defaultdict(int), 0, 0
    for _, res, _ in _all_results(user_id):
        fx = res["forensic"]
        for u in fx["urls"]:
            if u["risk"] >= 15 and u["registered_domain"]:
                link_dom[u["registered_domain"]] += 1
        for k, v in fx["category_points"].items():
            cat_pts[k] += v
        att_flagged += sum(1 for a in fx["attachments"] if a["verdict"] != "Looks normal")
        auth_fail += any((fx["auth"].get(k) or "") in ("fail", "permerror") for k in ("spf", "dkim", "dmarc"))

    return {
        "kpis": {"total": total, "high": lv["High"], "medium": lv["Medium"], "low": lv["Low"],
                 "avg_score": round(sum(r["score"] for r in rows) / total, 1) if total else 0,
                 "links": sum(r["n_urls"] for r in rows), "bad_attachments": att_flagged,
                 "auth_failures": auth_fail,
                 "open_cases": sum(1 for r in rows if r["level"] != "Low" and r["status"] in ("New", "Investigating"))},
        "timeline": [{"date": d, **tl[d]} for d in day_keys],
        "risk_trend": [{"date": d,
                        "avg_score": round(sum(risk_days[d]) / len(risk_days[d]), 1) if risk_days[d] else None,
                        "count": len(risk_days[d])} for d in day_keys],
        "histogram": hist,
        "threat_types": types.most_common(),
        "sender_domains": sender_dom.most_common(8),
        "link_domains": link_dom.most_common(8),
        "category_points": dict(cat_pts),
        "scatter": [{"id": r["id"], "ai": round((r["ai_score"] or 0) * 100, 1), "score": r["score"], "level": r["level"]}
                    for r in rows[:300]],
        "recent": rows[:8],
        "statuses": dict(Counter(r["status"] for r in rows)),
    }


# ------------------------------------------------------------------------ IOCs
def iocs(user_id):
    """Indicators of compromise collected from every non-safe scan."""
    init_db()
    out = {"domains": {}, "senders": {}, "ips": {}, "hashes": {}}

    def bump(kind, key, rid, extra=""):
        if not key:
            return
        e = out[kind].setdefault(key, {"value": key, "count": 0, "cases": [], "info": extra})
        e["count"] += 1
        if rid not in e["cases"]:
            e["cases"].append(rid)

    for rid, res, _ in _all_results(user_id):
        if res["level"] == "Low":
            continue
        fx = res["forensic"]
        for u in fx["urls"]:
            if u["risk"] >= 15:
                bump("domains", u["registered_domain"], rid, "; ".join(f[1] for f in u["flags"])[:120])
        bump("senders", res["sender"]["address"], rid, res["threat_type"])
        bump("ips", fx["routing"]["origin_ip"], rid, "origin of the message")
        for a in fx["attachments"]:
            if a["verdict"] != "Looks normal":
                bump("hashes", a["sha256"], rid, a["filename"])
    return {k: sorted(v.values(), key=lambda e: -e["count"]) for k, v in out.items()}
