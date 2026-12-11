import json
import logging
import math
import os
import re
import secrets
import time
from datetime import datetime

import phonenumbers
import requests
import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from phonenumbers import carrier, geocoder, timezone as ph_timezone
from pydantic import BaseModel
from typing import Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("geotrack")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# Config: secrets come from a local .env file (never committed to git)
# ---------------------------------------------------------------------------
def load_env_file() -> None:
    path = os.path.join(BASE_DIR, ".env")
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key:
                    os.environ.setdefault(key, value)
    except OSError as exc:
        log.warning("Could not read .env file: %s", exc)


load_env_file()

AUTH_USERNAME = os.environ.get("AUTH_USERNAME", "admin")
AUTH_PASSWORD = os.environ.get("AUTH_PASSWORD", "")

if not AUTH_PASSWORD or len(AUTH_PASSWORD) < 8:
    AUTH_PASSWORD = secrets.token_urlsafe(12)
    log.warning(
        "AUTH_PASSWORD is not set in .env. Temporary password for this run: %s",
        AUTH_PASSWORD,
    )
elif len(AUTH_PASSWORD) < 12:
    log.warning("Your password is short. Use 12 characters or more for a personal app.")

log.info("Login user is set to: %s", AUTH_USERNAME)

NESHAN_SERVICE_KEY = os.environ.get("NESHAN_SERVICE_KEY", "").strip()
if not NESHAN_SERVICE_KEY:
    log.warning("NESHAN_SERVICE_KEY is not set. Route drawing will not work.")

SESSION_MAX_AGE = int(os.environ.get("SESSION_HOURS", "12")) * 3600
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
COOKIE_NAME = "geotrack_auth"

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8000"))

TRACKING_TTL = 24 * 60 * 60  # tracking links expire after one day
MAX_TRACKING_IDS = 500
LOGIN_WINDOW = 10 * 60
LOGIN_MAX_ATTEMPTS = 8
GLOBAL_WINDOW = 15 * 60
GLOBAL_MAX_FAILURES = 20
GLOBAL_BLOCK_SECONDS = 10 * 60
MAX_ROUTE_POINTS = 6000
MAX_ROUTE_STEPS = 200
MAX_ALTERNATIVE_ROUTES = 4


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class LoginData(BaseModel):
    username: str
    password: str


class LocationData(BaseModel):
    tracking_id: str
    lat: float
    lon: float
    name: str = ""
    accuracy: Optional[float] = None


class PhoneData(BaseModel):
    phone: str


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
app = FastAPI(title="GeoTrack", docs_url=None, redoc_url=None, openapi_url=None)
locations: dict[str, dict] = {}
history_data: list[dict] = []
_login_attempts: dict[str, list[float]] = {}
_global_failures: list[float] = []
_global_block_until = 0.0
_sessions: dict[str, float] = {}
_page_cache: dict[str, tuple[float, str]] = {}
_camera_cache: dict = {"mtime": 0.0, "items": []}

TRACKING_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,32}$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(self), microphone=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://static.neshan.org; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://static.neshan.org; "
        "font-src 'self' data: https://fonts.gstatic.com https://static.neshan.org; "
        "img-src 'self' data: blob: https:; "
        "connect-src 'self' https:; "
        "worker-src 'self' blob:; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
}


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    response.headers.setdefault("Cache-Control", "no-store")
    return response


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def create_session() -> str:
    now = time.time()
    for sid in [k for k, exp in _sessions.items() if exp <= now]:
        _sessions.pop(sid, None)
    sid = secrets.token_urlsafe(32)
    _sessions[sid] = now + SESSION_MAX_AGE
    return sid


def is_authed(request: Request) -> bool:
    sid = request.cookies.get(COOKIE_NAME) or ""
    if not sid:
        return False
    expires = _sessions.get(sid)
    if not expires:
        return False
    if expires <= time.time():
        _sessions.pop(sid, None)
        return False
    return True


def require_auth(request: Request) -> None:
    if not is_authed(request):
        raise HTTPException(status_code=401, detail="Unauthorized")


def read_page(name: str) -> str:
    """Read a UI page, cached until the file changes."""
    path = os.path.join(BASE_DIR, "ui", name)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return f"<h1>File ui/{name} not found!</h1>"
    cached = _page_cache.get(name)
    if cached and cached[0] == mtime:
        return cached[1]
    try:
        with open(path, "r", encoding="utf-8") as fh:
            html = fh.read()
    except OSError:
        return f"<h1>File ui/{name} not found!</h1>"
    _page_cache[name] = (mtime, html)
    return html


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def login_blocked(ip: str) -> bool:
    now = time.time()
    if _global_block_until > now:
        return True
    attempts = [t for t in _login_attempts.get(ip, []) if now - t < LOGIN_WINDOW]
    if attempts:
        _login_attempts[ip] = attempts
    else:
        _login_attempts.pop(ip, None)
    return len(attempts) >= LOGIN_MAX_ATTEMPTS


def register_failed_login(ip: str) -> None:
    global _global_block_until
    now = time.time()
    _login_attempts.setdefault(ip, []).append(now)
    _global_failures[:] = [t for t in _global_failures if now - t < GLOBAL_WINDOW]
    _global_failures.append(now)
    if len(_global_failures) >= GLOBAL_MAX_FAILURES:
        _global_block_until = now + GLOBAL_BLOCK_SECONDS
        _global_failures.clear()
        log.warning(
            "Many failed logins. Login is closed for %s minutes.", GLOBAL_BLOCK_SECONDS // 60
        )


def purge_tracking() -> None:
    now = time.time()
    for tid in [k for k, v in locations.items() if now - v["created"] > TRACKING_TTL]:
        locations.pop(tid, None)
    while len(locations) > MAX_TRACKING_IDS:
        oldest = min(locations.items(), key=lambda kv: kv[1]["created"])[0]
        locations.pop(oldest, None)


def decode_polyline(encoded: str, precision: int = 5) -> list[list[float]]:
    """Decode a Google/Mapbox encoded polyline into [[lat, lon], ...]."""
    coords: list[list[float]] = []
    if not encoded:
        return coords
    factor = float(10 ** precision)
    index = 0
    lat = 0
    lng = 0
    length = len(encoded)
    while index < length:
        for target in (0, 1):
            shift = 0
            result = 0
            while True:
                if index >= length:
                    return coords
                byte = ord(encoded[index]) - 63
                index += 1
                result |= (byte & 0x1F) << shift
                shift += 5
                if byte < 0x20:
                    break
            delta = ~(result >> 1) if result & 1 else (result >> 1)
            if target == 0:
                lat += delta
            else:
                lng += delta
        coords.append([lat / factor, lng / factor])
    return coords


def haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius = 6371000.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = phi2 - phi1
    d_lambda = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    return 2 * radius * math.asin(math.sqrt(a))


def step_level(distance: float, duration: float) -> str:
    """Traffic level of one step, from its average speed."""
    if distance <= 5 or duration <= 0:
        return "free"
    speed_kmh = (distance / duration) * 3.6
    if speed_kmh >= 38:
        return "free"
    if speed_kmh >= 20:
        return "medium"
    return "heavy"


def delay_level(delay: float, free_duration: float) -> str:
    if free_duration <= 0:
        return "free"
    ratio = delay / free_duration
    if ratio >= 0.25:
        return "heavy"
    if ratio >= 0.08:
        return "medium"
    return "free"


def load_cameras() -> list[dict]:
    """Traffic cameras from cameras.json (the user fills this file)."""
    path = os.path.join(BASE_DIR, "cameras.json")
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return []
    if _camera_cache["mtime"] == mtime:
        return _camera_cache["items"]
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        log.warning("cameras.json is not valid JSON: %s", exc)
        return []

    raw_items = data.get("cameras") if isinstance(data, dict) else data
    items = []
    for item in raw_items or []:
        if not isinstance(item, dict):
            continue
        try:
            lat = float(item["lat"])
            lon = float(item["lon"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
            continue
        items.append({"name": str(item.get("name") or "Camera")[:40], "lat": lat, "lon": lon})
        if len(items) >= 500:
            break

    _camera_cache["mtime"] = mtime
    _camera_cache["items"] = items
    return items


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def get_login_page(request: Request):
    if is_authed(request):
        return RedirectResponse(url="/dashboard")
    return HTMLResponse(read_page("login.html"))


@app.get("/dashboard", response_class=HTMLResponse)
async def get_dashboard(request: Request):
    if not is_authed(request):
        return RedirectResponse(url="/")
    return HTMLResponse(read_page("dashboard.html"))


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)


@app.get("/manifest.webmanifest")
async def manifest():
    return JSONResponse(
        {
            "name": "GeoTrack",
            "short_name": "GeoTrack",
            "description": "Personal map, routing and tracking dashboard",
            "start_url": "/dashboard",
            "scope": "/",
            "display": "standalone",
            "orientation": "portrait",
            "background_color": "#05070d",
            "theme_color": "#05070d",
            "icons": [
                {"src": "/icon.png", "sizes": "192x192", "type": "image/jpeg"},
                {"src": "/icon.png", "sizes": "512x512", "type": "image/jpeg"},
            ],
        }
    )


@app.get("/sw.js")
async def service_worker():
    script = (
        "const CACHE='geotrack-v1';\n"
        "self.addEventListener('install',e=>{self.skipWaiting();});\n"
        "self.addEventListener('activate',e=>{e.waitUntil(self.clients.claim());});\n"
        "self.addEventListener('fetch',e=>{\n"
        "  if(e.request.method!=='GET')return;\n"
        "  e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));\n"
        "});\n"
    )
    return Response(content=script, media_type="application/javascript")


@app.get("/icon.png")
async def app_icon():
    path = os.path.join(BASE_DIR, "ui", "icon.png")
    if not os.path.exists(path):
        return Response(status_code=404)
    return FileResponse(path, media_type="image/jpeg")


@app.post("/api/login")
async def login(data: LoginData, request: Request):
    ip = client_ip(request)
    if login_blocked(ip):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")

    user_ok = secrets.compare_digest(data.username.strip().lower(), AUTH_USERNAME.lower())
    pass_ok = secrets.compare_digest(data.password, AUTH_PASSWORD)

    if not (user_ok and pass_ok):
        register_failed_login(ip)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    _login_attempts.pop(ip, None)
    session_id = create_session()
    response = JSONResponse({"status": "success"})
    response.set_cookie(
        key=COOKIE_NAME,
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        max_age=SESSION_MAX_AGE,
        path="/",
    )
    return response


@app.post("/api/logout")
async def logout(request: Request):
    sid = request.cookies.get(COOKIE_NAME) or ""
    if sid:
        _sessions.pop(sid, None)
    response = JSONResponse({"status": "ok"})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


# ---------------------------------------------------------------------------
# Phone analysis
# ---------------------------------------------------------------------------
@app.post("/api/analyze_phone")
async def analyze_phone(data: PhoneData, request: Request):
    require_auth(request)
    try:
        parsed = phonenumbers.parse(data.phone, None)
        if not phonenumbers.is_possible_number(parsed):
            return {"error": "شماره غیرممکن"}
        zones = ph_timezone.time_zones_for_number(parsed)
        kind = phonenumbers.number_type(parsed)
        kinds = {
            phonenumbers.PhoneNumberType.MOBILE: "mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "fixed",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_or_mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "toll_free",
            phonenumbers.PhoneNumberType.VOIP: "voip",
        }
        return {
            "valid": phonenumbers.is_valid_number(parsed),
            "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
            "country": geocoder.description_for_number(parsed, "fa") or "نامشخص",
            "carrier": carrier.name_for_number(parsed, "fa") or "نامشخص",
            "region": phonenumbers.region_code_for_number(parsed) or "",
            "timezone": ", ".join(zones) if zones else "",
            "type": kinds.get(kind, "other"),
        }
    except Exception:
        return {"error": "شماره نامعتبر است"}


@app.get("/api/history")
async def get_history(request: Request):
    require_auth(request)
    return history_data[-10:][::-1]


@app.get("/api/cameras")
async def get_cameras(request: Request):
    require_auth(request)
    cameras = load_cameras()
    return {"ok": True, "cameras": cameras}


# ---------------------------------------------------------------------------
# Routing (Neshan direction API)
# ---------------------------------------------------------------------------
def neshan_get(path: str, params: str) -> dict:
    if not NESHAN_SERVICE_KEY:
        return {"__error__": 483}
    url = f"https://api.neshan.org{path}?{params}"
    try:
        res = requests.get(url, headers={"Api-Key": NESHAN_SERVICE_KEY}, timeout=12)
    except requests.RequestException:
        log.exception("Neshan request failed: %s", path)
        return {"__error__": "network"}
    if res.status_code != 200:
        log.warning("Neshan %s error %s: %s", path, res.status_code, res.text[:200])
        return {"__error__": res.status_code}
    try:
        return res.json()
    except ValueError:
        return {"__error__": "json"}


def neshan_error(code) -> tuple[str, str]:
    """Error code for the UI plus a Persian fallback message."""
    if code == "network":
        return "network", "ارتباط با سرور مسیریابی برقرار نشد."
    if code == "json":
        return "json", "پاسخ سرویس مسیریابی معتبر نبود."
    if code in (480, 483, 484, 485):
        return "no_key", "کلید وب‌سرویس نشان نامعتبر است."
    if code == 481:
        return "quota", "سهمیه سرویس مسیریابی نشان تمام شده است."
    if code == 482:
        return "rate", "تعداد درخواست مسیریابی زیاد بود. چند لحظه بعد امتحان کنید."
    if code in (404, 470):
        return "not_found", "مسیری بین این دو نقطه پیدا نشد."
    return "generic", f"خطای سرویس مسیریابی (کد {code})."


def sum_leg_values(route: dict, field: str) -> float:
    total = 0.0
    for leg in route.get("legs") or []:
        total += float((leg.get(field) or {}).get("value") or 0)
    return total


def free_duration_for(free_routes: list, distance: float):
    """Duration of the same trip without live traffic (matched by distance)."""
    best = None
    best_diff = None
    for route in free_routes:
        route_distance = sum_leg_values(route, "distance")
        route_duration = sum_leg_values(route, "duration")
        diff = abs(route_distance - distance)
        if best_diff is None or diff < best_diff:
            best_diff = diff
            best = route_duration
    if best is None or best <= 0:
        return None
    if best_diff is not None and best_diff > max(50.0, distance * 0.05):
        return None
    return best


def build_routes(
    origin_lat: float,
    origin_lon: float,
    dest_lat: float,
    dest_lon: float,
    alternatives: bool,
    avoid_traffic_zone: bool,
    use_traffic: bool,
) -> dict:
    params = (
        f"type=car&origin={origin_lat},{origin_lon}&destination={dest_lat},{dest_lon}"
        f"&alternative={'true' if alternatives else 'false'}"
        f"&avoidTrafficZone={'true' if avoid_traffic_zone else 'false'}"
    )
    if not NESHAN_SERVICE_KEY:
        return {
            "ok": False,
            "error_code": "no_key",
            "error": "کلید وب‌سرویس نشان در .env تنظیم نشده است.",
        }

    path = "/v4/direction" if use_traffic else "/v4/direction/no-traffic"
    payload = neshan_get(path, params)
    if "__error__" in payload:
        code, message = neshan_error(payload["__error__"])
        return {"ok": False, "error_code": code, "error": message}

    raw_routes = payload.get("routes") or []
    if not raw_routes:
        return {
            "ok": False,
            "error_code": "not_found",
            "error": "مسیری بین این دو نقطه پیدا نشد.",
        }

    free_routes = []
    if use_traffic:
        free_payload = neshan_get("/v4/direction/no-traffic", params)
        if "__error__" not in free_payload:
            free_routes = free_payload.get("routes") or []

    routes = []
    for raw in raw_routes[:MAX_ALTERNATIVE_ROUTES]:
        polyline = raw.get("overview_polyline") or {}
        encoded = polyline.get("points") if isinstance(polyline, dict) else polyline
        points = decode_polyline(encoded or "")[:MAX_ROUTE_POINTS]
        if len(points) < 2:
            continue

        distance = sum_leg_values(raw, "distance")
        duration = sum_leg_values(raw, "duration")
        if distance <= 0:
            distance = sum(
                haversine_meters(points[i][0], points[i][1], points[i + 1][0], points[i + 1][1])
                for i in range(len(points) - 1)
            )

        legs = raw.get("legs") or [{}]
        summary = legs[0].get("summary") or ""

        steps = []
        cumulative = 0.0
        for step in legs[0].get("steps") or []:
            step_distance = float((step.get("distance") or {}).get("value") or 0)
            step_duration = float((step.get("duration") or {}).get("value") or 0)
            steps.append(
                {
                    "instruction": step.get("instruction") or "",
                    "name": step.get("name") or "",
                    "distance": step_distance,
                    "duration": step_duration,
                    "cum": cumulative,
                    "type": step.get("type") or "",
                    "modifier": step.get("modifier") or "",
                    "level": step_level(step_distance, step_duration),
                }
            )
            cumulative += step_distance
            if len(steps) >= MAX_ROUTE_STEPS:
                break

        duration_free = free_duration_for(free_routes, distance) if use_traffic else None
        delay = None
        level = "free"
        if use_traffic and duration_free and duration_free > 0:
            delay = max(duration - duration_free, 0.0)
            level = delay_level(delay, duration_free)
        elif use_traffic and duration > 0 and distance > 0:
            level = step_level(distance, duration)

        routes.append(
            {
                "points": points,
                "distance": distance,
                "duration": duration,
                "duration_free": duration_free,
                "delay": delay,
                "level": level,
                "summary": summary,
                "steps": steps,
            }
        )

    if not routes:
        return {
            "ok": False,
            "error_code": "generic",
            "error": "خط رسم مسیر از سرویس دریافت نشد.",
        }

    return {"ok": True, "used_traffic": use_traffic, "routes": routes}


@app.get("/api/route")
def get_route(
    request: Request,
    origin_lat: float = Query(..., ge=-90, le=90),
    origin_lon: float = Query(..., ge=-180, le=180),
    dest_lat: float = Query(..., ge=-90, le=90),
    dest_lon: float = Query(..., ge=-180, le=180),
    alternatives: bool = False,
    avoid_traffic_zone: bool = False,
    traffic: bool = True,
):
    require_auth(request)
    return build_routes(
        origin_lat,
        origin_lon,
        dest_lat,
        dest_lon,
        alternatives,
        avoid_traffic_zone,
        traffic,
    )


# ---------------------------------------------------------------------------
# Live tracking
# ---------------------------------------------------------------------------
@app.post("/api/tracking")
async def create_tracking(request: Request):
    require_auth(request)
    purge_tracking()
    tracking_id = secrets.token_urlsafe(9)
    locations[tracking_id] = {
        "lat": None,
        "lon": None,
        "name": "",
        "points": [],
        "created": time.time(),
        "updated": None,
    }
    return {"status": "success", "id": tracking_id}


@app.post("/api/location")
async def receive_location(data: LocationData):
    if not TRACKING_ID_RE.fullmatch(data.tracking_id):
        raise HTTPException(status_code=400, detail="Invalid tracking id")
    entry = locations.get(data.tracking_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Unknown tracking id")

    entry["lat"] = data.lat
    entry["lon"] = data.lon
    entry["updated"] = time.time()
    name = (data.name or "").strip()[:60]
    if name:
        entry["name"] = name
    points = entry.setdefault("points", [])
    points.append(
        {
            "lat": data.lat,
            "lon": data.lon,
            "time": datetime.now().strftime("%H:%M:%S"),
            "accuracy": data.accuracy,
        }
    )
    del points[:-500]
    history_data.append({"time": datetime.now().strftime("%H:%M:%S"), "lat": data.lat, "lon": data.lon})
    del history_data[:-200]
    return {"status": "success"}


@app.get("/api/trackings")
async def list_trackings(request: Request):
    require_auth(request)
    purge_tracking()
    items = []
    for tid, entry in locations.items():
        items.append(
            {
                "id": tid,
                "name": entry.get("name", ""),
                "lat": entry.get("lat"),
                "lon": entry.get("lon"),
                "updated": entry.get("updated"),
                "points": entry.get("points", []),
            }
        )
    items.sort(key=lambda item: item["updated"] or 0, reverse=True)
    return {"trackings": items}


@app.get("/api/get_location/{tracking_id}")
async def get_location(tracking_id: str, request: Request):
    require_auth(request)
    entry = locations.get(tracking_id)
    if entry and entry["lat"] is not None:
        return {
            "status": "found",
            "lat": entry["lat"],
            "lon": entry["lon"],
            "name": entry.get("name", ""),
            "points": entry.get("points", []),
        }
    return {"status": "waiting"}


TRACK_CARD_STYLE = """
    *{box-sizing:border-box;margin:0;padding:0;font-family:'Vazirmatn',Tahoma,sans-serif}
    body{background:#05070d;color:#e8eefc;min-height:100dvh;display:flex;align-items:center;
      justify-content:center;padding:24px;position:relative;overflow:hidden}
    body::before{content:'';position:absolute;width:130vmax;height:130vmax;top:-40%;left:-40%;
      background:radial-gradient(circle,rgba(56,189,248,.16),transparent 45%);animation:spin 26s linear infinite}
    @keyframes spin{to{transform:rotate(360deg)}}
    .card{position:relative;background:rgba(13,18,30,.78);backdrop-filter:blur(18px);
      border:1px solid rgba(120,170,255,.16);border-radius:24px;padding:34px 26px;width:100%;
      max-width:400px;text-align:center;box-shadow:0 24px 60px rgba(0,0,0,.55)}
    .pin{width:64px;height:64px;margin:0 auto 18px;border-radius:20px;display:grid;place-items:center;
      font-size:30px;background:linear-gradient(135deg,#0ea5e9,#6366f1);box-shadow:0 10px 26px rgba(56,189,248,.35)}
    h1{font-size:20px;margin-bottom:10px}
    p{color:#8fa0bd;font-size:14px;line-height:1.8;margin-bottom:24px}
    button{width:100%;padding:16px;border:none;border-radius:14px;font-size:15px;font-weight:700;
      color:#04121a;cursor:pointer;background:linear-gradient(135deg,#34d399,#10b981);
      box-shadow:0 10px 26px rgba(16,185,129,.3);transition:.22s}
    button:active{transform:scale(.98)}
    button:disabled{opacity:.65;cursor:default}
    #status{margin-top:18px;font-size:13px;font-weight:700;line-height:1.8;min-height:20px}
    input{width:100%;padding:13px 14px;border-radius:12px;font-size:14px;font-family:inherit;
      color:#e8eefc;background:rgba(0,0,0,.4);border:1px solid rgba(255,255,255,.12);
      outline:none;margin-bottom:12px;text-align:center}
    input:focus{border-color:rgba(56,189,248,.7)}
    .note{font-size:11.5px;color:#6d7f9c;line-height:1.9;margin-top:14px}
    .stop{display:none;margin-top:10px;background:linear-gradient(135deg,#f87171,#ef4444);
      box-shadow:0 10px 26px rgba(239,68,68,.28)}
    .stop.show{display:block}
"""

TRACK_CARD_HTML = """<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="theme-color" content="#05070d">
<title>GeoTrack - ارسال موقعیت</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;700&display=swap">
<style>__STYLE__</style>
</head>
<body>
  <div class="card">
    <div class="pin">📍</div>
    <h1>اشتراک موقعیت</h1>
    <p>با زدن دکمه زیر، موقعیت مکانی شما تا وقتی روشن است برای صاحب این داشبورد فرستاده می‌شود. هر لحظه می‌توانید متوقف کنید.</p>
    <input id="name-input" type="text" maxlength="60" placeholder="نام شما (اختیاری)" autocomplete="name">
    <button id="share-btn" type="button">شروع اشتراک‌گذاری موقعیت</button>
    <button id="stop-btn" class="stop" type="button">توقف اشتراک‌گذاری</button>
    <div id="status"></div>
    <div class="note">موقعیت شما فقط تا ۲۴ ساعت نگه داشته می‌شود و با زدن «توقف» یا بستن صفحه، ارسال قطع می‌شود.</div>
  </div>
<script>
(function () {
  var TRACKING_ID = "__ID__";
  var btn = document.getElementById('share-btn');
  var status = document.getElementById('status');

  function setStatus(text, color) {
    status.textContent = text;
    status.style.color = color;
  }

  var nameInput = document.getElementById('name-input');
  var stopBtn = document.getElementById('stop-btn');
  var watchId = null;
  var lastSent = 0;
  var lastLat = null;
  var lastLon = null;
  var count = 0;

  function sendData(lat, lon, accuracy) {
    return fetch('/api/location', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tracking_id: TRACKING_ID,
        lat: lat,
        lon: lon,
        name: nameInput.value.trim(),
        accuracy: accuracy || null
      })
    });
  }

  function onPosition(position) {
    var c = position.coords;
    var now = Date.now();
    var moved = lastLat === null || Math.abs(c.latitude - lastLat) > 0.00005 || Math.abs(c.longitude - lastLon) > 0.00005;
    if (!moved && now - lastSent < 5000) { return; }
    lastSent = now;
    lastLat = c.latitude;
    lastLon = c.longitude;
    sendData(c.latitude, c.longitude, c.accuracy).then(function (res) {
      if (!res.ok) { throw new Error('bad response'); }
      count += 1;
      setStatus('در حال ارسال موقعیت… (' + count + ')', '#34d399');
    }).catch(function () {
      setStatus('خطا در ارسال. دوباره تلاش می‌شود…', '#f59e0b');
    });
  }

  function stopSharing() {
    if (watchId !== null) {
      navigator.geolocation.clearWatch(watchId);
      watchId = null;
    }
    btn.disabled = false;
    btn.textContent = 'شروع دوباره اشتراک‌گذاری';
    stopBtn.classList.remove('show');
    setStatus('ارسال متوقف شد.', '#8fa0bd');
  }

  btn.addEventListener('click', function () {
    if (!navigator.geolocation) {
      setStatus('مرورگر شما از موقعیت مکانی پشتیبانی نمی‌کند.', '#ef4444');
      return;
    }
    setStatus('در حال دریافت سیگنال GPS…', '#f59e0b');
    if (watchId === null) {
      watchId = navigator.geolocation.watchPosition(onPosition, function () {
        setStatus('دسترسی به موقعیت داده نشد. اجازه دسترسی را فعال کنید.', '#ef4444');
        stopSharing();
      }, { enableHighAccuracy: true, timeout: 30000, maximumAge: 5000 });
    }
    btn.disabled = true;
    btn.textContent = 'در حال ارسال…';
    stopBtn.classList.add('show');
  });

  stopBtn.addEventListener('click', stopSharing);
  window.addEventListener('pagehide', function () {
    if (watchId !== null) { navigator.geolocation.clearWatch(watchId); }
  });
})();
</script>
</body>
</html>
"""


@app.get("/track/{tracking_id}", response_class=HTMLResponse)
async def get_track_page(tracking_id: str):
    if not TRACKING_ID_RE.fullmatch(tracking_id) or tracking_id not in locations:
        raise HTTPException(status_code=404, detail="Link not found or expired")
    html = (
        TRACK_CARD_HTML.replace("__STYLE__", TRACK_CARD_STYLE)
        .replace("__ID__", tracking_id)
    )
    return HTMLResponse(html)


if __name__ == "__main__":
    if HOST == "0.0.0.0":
        log.warning("Server is reachable from your local network. Use a VPN or HTTPS for public access.")
    uvicorn.run(app, host=HOST, port=PORT, log_level="info")
