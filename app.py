"""
JavaGoat HR - Flask backend (Supabase)
"""
import hashlib
import hmac
import os
from datetime import date, timedelta
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory
from supabase import Client, create_client

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(__name__, template_folder=TEMPLATE_DIR)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # base64 avatars are small (<= 200x200)

SUPABASE_URL = os.environ.get("SUPABASE_URL")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY")
SECRET_KEY = os.environ.get("SECRET_KEY", "javagoat-dev-secret-change-me")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@javagoat.hr")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "password123")

_db: Client | None = None


def get_db() -> Client:
    """Lazily create the Supabase client so /healthz works even if env vars are missing."""
    global _db
    if _db is None:
        if not SUPABASE_URL or not SUPABASE_KEY:
            raise RuntimeError("SUPABASE_URL and SUPABASE_KEY environment variables are not set")
        _db = create_client(SUPABASE_URL, SUPABASE_KEY)
    return _db


# --------------------------------------------------------------------------
# Auth (mock, stateless HMAC token so it works across multiple gunicorn workers)
# --------------------------------------------------------------------------
def make_token(email: str) -> str:
    return hmac.new(SECRET_KEY.encode(), email.encode(), hashlib.sha256).hexdigest()


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        token = header[7:] if header.startswith("Bearer ") else ""
        if not token or not hmac.compare_digest(token, make_token(ADMIN_EMAIL)):
            return jsonify({"error": "Unauthorized"}), 401
        return fn(*args, **kwargs)

    return wrapper


def error_response(exc: Exception, status: int = 400):
    msg = getattr(exc, "message", None) or str(exc)
    if "violates foreign key" in msg:
        status, msg = 409, "This record is referenced by other records."
    elif "duplicate key" in msg:
        status, msg = 409, "A record with these values already exists."
    return jsonify({"error": msg}), status


# --------------------------------------------------------------------------
# Entity configuration
# --------------------------------------------------------------------------
NUMERIC_FIELDS = {"salary", "basic_salary", "allowances", "deductions", "net_salary"}
INTEGER_FIELDS = {"department_id", "position_id", "employee_id"}

ENTITIES = {
    "departments": {
        "table": "departments",
        "select": "*",
        "order": ("name", False),
        "fields": ["name", "head", "description"],
        "required": ["name"],
    },
    "positions": {
        "table": "positions",
        "select": "*, departments(name)",
        "order": ("title", False),
        "fields": ["title", "department_id", "description"],
        "required": ["title"],
        "flatten": {"departments": {"name": "department_name"}},
    },
    "employees": {
        "table": "employees",
        "select": "*, departments(name), positions(title)",
        "order": ("created_at", True),
        "fields": ["name", "email", "phone", "profile_pic", "salary", "status",
                   "department_id", "position_id", "hire_date"],
        "required": ["name", "email"],
        "flatten": {"departments": {"name": "department_name"}, "positions": {"title": "position_title"}},
    },
    "attendance": {
        "table": "attendance",
        "select": "*, employees(name)",
        "order": ("date", True),
        "fields": ["employee_id", "date", "check_in", "check_out", "status"],
        "required": ["employee_id", "date"],
        "flatten": {"employees": {"name": "employee_name"}},
    },
    "leaves": {
        "table": "leaves",
        "select": "*, employees(name)",
        "order": ("created_at", True),
        "fields": ["employee_id", "leave_type", "start_date", "end_date", "reason", "status"],
        "required": ["employee_id", "leave_type", "start_date", "end_date"],
        "flatten": {"employees": {"name": "employee_name"}},
    },
    "payroll": {
        "table": "payroll",
        "select": "*, employees(name)",
        "order": ("created_at", True),
        "fields": ["employee_id", "month", "basic_salary", "allowances", "deductions", "net_salary", "status"],
        "required": ["employee_id", "month", "basic_salary"],
        "flatten": {"employees": {"name": "employee_name"}},
    },
}


def flatten(cfg: dict, row: dict) -> dict:
    for rel, mapping in cfg.get("flatten", {}).items():
        nested = row.pop(rel, None) or {}
        for src, dst in mapping.items():
            row[dst] = nested.get(src)
    return row


def clean_payload(cfg: dict, data: dict) -> dict:
    """Keep only whitelisted fields that are PRESENT in the payload (enables partial updates)."""
    out = {}
    for field in cfg["fields"]:
        if field not in data:
            continue
        value = data[field]
        if isinstance(value, str):
            value = value.strip()
            if value == "":
                value = None
        if value is not None:
            if field in NUMERIC_FIELDS:
                try:
                    value = float(value)
                except (TypeError, ValueError):
                    raise ValueError(f"'{field}' must be a number")
            elif field in INTEGER_FIELDS:
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    raise ValueError(f"'{field}' must be an integer id")
        out[field] = value
    return out


def calc_net(basic, allowances, deductions) -> float:
    return round(float(basic or 0) + float(allowances or 0) - float(deductions or 0), 2)


def fetch_one(cfg: dict, item_id: int):
    res = get_db().table(cfg["table"]).select(cfg["select"]).eq("id", item_id).limit(1).execute()
    if not res.data:
        return None
    return flatten(cfg, res.data[0])


# --------------------------------------------------------------------------
# Pages & health
# --------------------------------------------------------------------------
@app.route("/")
def index():
    # Served as a static file so JS template literals never collide with Jinja syntax.
    return send_from_directory(TEMPLATE_DIR, "index.html")


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"}), 200


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if email == ADMIN_EMAIL.lower() and hmac.compare_digest(password, ADMIN_PASSWORD):
        return jsonify({
            "token": make_token(ADMIN_EMAIL),
            "user": {"name": "Admin", "email": ADMIN_EMAIL, "role": "HR Administrator"},
        })
    return jsonify({"error": "Invalid email or password"}), 401


# --------------------------------------------------------------------------
# Generic CRUD
# --------------------------------------------------------------------------
def get_cfg(entity: str):
    return ENTITIES.get(entity)


@app.route("/api/<entity>", methods=["GET"])
@require_auth
def list_items(entity):
    cfg = get_cfg(entity)
    if not cfg:
        return jsonify({"error": "Not found"}), 404
    try:
        col, desc = cfg["order"]
        res = get_db().table(cfg["table"]).select(cfg["select"]).order(col, desc=desc).execute()
        rows = [flatten(cfg, r) for r in res.data]
        if entity == "departments":
            counts = {}
            emps = get_db().table("employees").select("department_id").execute().data
            for e in emps:
                if e["department_id"] is not None:
                    counts[e["department_id"]] = counts.get(e["department_id"], 0) + 1
            for r in rows:
                r["employee_count"] = counts.get(r["id"], 0)
        return jsonify(rows)
    except Exception as exc:  # noqa: BLE001
        return error_response(exc, 500)


@app.route("/api/<entity>/<int:item_id>", methods=["GET"])
@require_auth
def get_item(entity, item_id):
    cfg = get_cfg(entity)
    if not cfg:
        return jsonify({"error": "Not found"}), 404
    try:
        row = fetch_one(cfg, item_id)
        if not row:
            return jsonify({"error": f"{entity[:-1].capitalize()} not found"}), 404
        return jsonify(row)
    except Exception as exc:  # noqa: BLE001
        return error_response(exc, 500)


@app.route("/api/<entity>", methods=["POST"])
@require_auth
def create_item(entity):
    cfg = get_cfg(entity)
    if not cfg:
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True) or {}
    try:
        payload = clean_payload(cfg, data)
        missing = [f for f in cfg["required"] if payload.get(f) is None]
        if missing:
            return jsonify({"error": "Missing required field(s): " + ", ".join(missing)}), 400
        # drop empty optional values so DB defaults apply
        payload = {k: v for k, v in payload.items() if v is not None}
        if entity == "payroll":
            payload.setdefault("allowances", 0)
            payload.setdefault("deductions", 0)
            if "net_salary" not in payload:
                payload["net_salary"] = calc_net(payload["basic_salary"], payload["allowances"], payload["deductions"])
        res = get_db().table(cfg["table"]).insert(payload).execute()
        created = fetch_one(cfg, res.data[0]["id"])
        return jsonify(created), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:  # noqa: BLE001
        return error_response(exc)


@app.route("/api/<entity>/<int:item_id>", methods=["PUT", "PATCH"])
@require_auth
def update_item(entity, item_id):
    """Partial update: only fields present in the JSON body are written."""
    cfg = get_cfg(entity)
    if not cfg:
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True) or {}
    try:
        payload = clean_payload(cfg, data)
        if not payload:
            return jsonify({"error": "No updatable fields supplied"}), 400
        for f in cfg["required"]:
            if f in payload and payload[f] is None:
                return jsonify({"error": f"'{f}' cannot be empty"}), 400

        if entity == "payroll" and "net_salary" not in payload and \
                any(k in payload for k in ("basic_salary", "allowances", "deductions")):
            current = fetch_one(cfg, item_id)
            if not current:
                return jsonify({"error": "Payroll not found"}), 404
            merged = {k: payload.get(k, current.get(k)) for k in ("basic_salary", "allowances", "deductions")}
            payload["net_salary"] = calc_net(merged["basic_salary"], merged["allowances"], merged["deductions"])

        res = get_db().table(cfg["table"]).update(payload).eq("id", item_id).execute()
        if not res.data:
            return jsonify({"error": f"{entity[:-1].capitalize()} not found"}), 404
        return jsonify(fetch_one(cfg, item_id))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:  # noqa: BLE001
        return error_response(exc)


@app.route("/api/<entity>/<int:item_id>", methods=["DELETE"])
@require_auth
def delete_item(entity, item_id):
    cfg = get_cfg(entity)
    if not cfg:
        return jsonify({"error": "Not found"}), 404
    try:
        res = get_db().table(cfg["table"]).delete().eq("id", item_id).execute()
        if not res.data:
            return jsonify({"error": f"{entity[:-1].capitalize()} not found"}), 404
        return jsonify({"success": True})
    except Exception as exc:  # noqa: BLE001
        return error_response(exc)


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------
def shift_month(d: date, n: int) -> date:
    y, m = d.year, d.month - n
    while m <= 0:
        m += 12
        y -= 1
    return date(y, m, 1)


@app.route("/api/dashboard/stats", methods=["GET"])
@require_auth
def dashboard_stats():
    try:
        db = get_db()
        today = date.today()

        emps = db.table("employees").select(
            "id,name,profile_pic,status,hire_date,department_id,positions(title)").execute().data
        depts = db.table("departments").select("id,name").execute().data
        positions = db.table("positions").select("id").execute().data
        leaves = db.table("leaves").select("id,status").execute().data

        # ---- cards
        week_start = today - timedelta(days=6)
        att = db.table("attendance").select("date,status").gte("date", week_start.isoformat()).execute().data
        present_today = sum(1 for a in att if a["date"] == today.isoformat() and a["status"] in ("Present", "Late"))

        payroll = db.table("payroll").select("net_salary").eq("month", today.strftime("%Y-%m")).execute().data
        monthly_payroll = round(sum(float(p["net_salary"] or 0) for p in payroll), 2)

        cards = {
            "total_employees": len(emps),
            "active_employees": sum(1 for e in emps if e["status"] == "Active"),
            "departments": len(depts),
            "positions": len(positions),
            "present_today": present_today,
            "pending_leaves": sum(1 for l in leaves if l["status"] == "Pending"),
            "monthly_payroll": monthly_payroll,
        }

        # ---- hiring trend (last 6 months)
        months = [shift_month(today, i) for i in range(5, -1, -1)]
        hire_counts = {m.strftime("%Y-%m"): 0 for m in months}
        for e in emps:
            key = (e.get("hire_date") or "")[:7]
            if key in hire_counts:
                hire_counts[key] += 1
        hiring_trend = {"labels": [m.strftime("%b %Y") for m in months], "data": list(hire_counts.values())}

        # ---- department mix
        dept_names = {d["id"]: d["name"] for d in depts}
        mix = {}
        for e in emps:
            label = dept_names.get(e["department_id"], "Unassigned")
            mix[label] = mix.get(label, 0) + 1
        department_mix = {"labels": list(mix.keys()), "data": list(mix.values())}

        # ---- attendance trend (last 7 days)
        days = [week_start + timedelta(days=i) for i in range(7)]
        buckets = {d.isoformat(): {"Present": 0, "Late": 0, "Absent": 0} for d in days}
        for a in att:
            b = buckets.get(a["date"])
            if b is not None and a["status"] in b:
                b[a["status"]] += 1
        attendance_trend = {
            "labels": [d.strftime("%a %d") for d in days],
            "present": [buckets[d.isoformat()]["Present"] for d in days],
            "late": [buckets[d.isoformat()]["Late"] for d in days],
            "absent": [buckets[d.isoformat()]["Absent"] for d in days],
        }

        # ---- status breakdown
        status_counts = {"Active": 0, "On Leave": 0, "Inactive": 0}
        for e in emps:
            status_counts[e["status"]] = status_counts.get(e["status"], 0) + 1
        status_breakdown = {"labels": list(status_counts.keys()), "data": list(status_counts.values())}

        # ---- employees list for the "Employees by Position" panel
        employees = sorted(
            [{
                "id": e["id"],
                "name": e["name"],
                "profile_pic": e.get("profile_pic"),
                "position": (e.get("positions") or {}).get("title"),
            } for e in emps],
            key=lambda x: x["name"].lower(),
        )

        return jsonify({
            "cards": cards,
            "hiring_trend": hiring_trend,
            "department_mix": department_mix,
            "attendance_trend": attendance_trend,
            "status_breakdown": status_breakdown,
            "employees": employees,
        })
    except Exception as exc:  # noqa: BLE001
        return error_response(exc, 500)


@app.errorhandler(404)
def not_found(_):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Not found"}), 404
    return send_from_directory(TEMPLATE_DIR, "index.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=os.environ.get("FLASK_DEBUG") == "1")
