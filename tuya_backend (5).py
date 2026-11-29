"""
tuya_backend.py
----------------
שרת Backend ב-Flask שמדבר עם Tuya Cloud API (OpenAPI) כדי לקרוא סטטוס
ולשלוח פקודות הדלקה/כיבוי אמיתיות למכשירים שלך (תריסים, מפסקים, מנורות וכו').

גרסה זו מיועדת לפריסה על Render.com - המפתחות נקראים ממשתני סביבה
(Environment Variables) ולא כתובים בקוד, כדי שיהיה בטוח להעלות ל-GitHub.

--- משתני סביבה שצריך להגדיר ב-Render ---
TUYA_ACCESS_ID      = ה-Client ID מהפרויקט ב-iot.tuya.com
TUYA_ACCESS_SECRET  = ה-Client Secret מהפרויקט
TUYA_API_ENDPOINT   = כתובת האזור, לרוב https://openapi.tuyaeu.com
TUYA_UID            = ה-UID של חשבון ה-Smart Life/Tuya Smart המקושר (ראה הסבר למטה)
SITE_API_KEY        = (אופציונלי) מפתח משלך להגנה על השרת מפני גישה זרה

--- איך משיגים את ה-UID ---
1. בפרויקט שלך ב-iot.tuya.com → לשונית "Devices" → "Link Tuya App Account"
2. אחרי שתקשר את חשבון ה-Smart Life/Tuya Smart שלך (סריקת QR מתוך האפליקציה),
   יופיע ברשימה חשבון מקושר עם UID - זה הערך שממלאים ב-TUYA_UID.
"""

import os
import time
import hmac
import hashlib
import requests
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

ACCESS_ID = os.environ.get("TUYA_ACCESS_ID", "")
ACCESS_SECRET = os.environ.get("TUYA_ACCESS_SECRET", "")
API_ENDPOINT = os.environ.get("TUYA_API_ENDPOINT", "https://openapi.tuyaeu.com")
TUYA_UID = os.environ.get("TUYA_UID", "")
API_KEY_FOR_SITE = os.environ.get("SITE_API_KEY", "")

app = Flask(__name__, static_folder=os.path.dirname(os.path.abspath(__file__)), static_url_path="")
CORS(app)

_token_cache = {"access_token": None, "expire_at": 0}


def _sign(msg: str) -> str:
    return hmac.new(
        ACCESS_SECRET.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256
    ).hexdigest().upper()


def _get_token() -> str:
    now = int(time.time() * 1000)
    if _token_cache["access_token"] and now < _token_cache["expire_at"]:
        return _token_cache["access_token"]

    t = str(now)
    path = "/v1.0/token?grant_type=1"
    content_sha256 = hashlib.sha256(b"").hexdigest()
    canonical = "GET" + "\n" + content_sha256 + "\n" + "" + "\n" + path
    str_to_sign = ACCESS_ID + t + canonical
    sign = _sign(str_to_sign)
    headers = {
        "client_id": ACCESS_ID,
        "sign": sign,
        "t": t,
        "sign_method": "HMAC-SHA256",
    }
    r = requests.get(API_ENDPOINT + path, headers=headers, timeout=10)
    data = r.json()
    if not data.get("success"):
        raise RuntimeError(f"Tuya token error: {data}")
    _token_cache["access_token"] = data["result"]["access_token"]
    _token_cache["expire_at"] = now + (data["result"]["expire_time"] - 60) * 1000
    return _token_cache["access_token"]


def _signed_request(method: str, path: str, body: str = ""):
    token = _get_token()
    t = str(int(time.time() * 1000))
    content_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
    str_to_sign = ACCESS_ID + token + t + method.upper() + "\n" + content_sha256 + "\n\n" + path
    sign = _sign(str_to_sign)
    headers = {
        "client_id": ACCESS_ID,
        "access_token": token,
        "sign": sign,
        "t": t,
        "sign_method": "HMAC-SHA256",
    }
    if method.upper() == "GET":
        r = requests.get(API_ENDPOINT + path, headers=headers, timeout=10)
    else:
        headers["Content-Type"] = "application/json"
        r = requests.post(API_ENDPOINT + path, headers=headers, data=body, timeout=10)
    return r.json()


def _check_api_key():
    if not API_KEY_FOR_SITE:
        return True
    return request.headers.get("X-API-Key") == API_KEY_FOR_SITE


@app.route("/", methods=["GET"])
def home():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/api/home-devices", methods=["GET"])
def api_home_devices():
    if not _check_api_key():
        return jsonify({"error": "unauthorized"}), 401
    if not TUYA_UID:
        return jsonify({"error": "TUYA_UID not configured"}), 400
    try:
        data = _signed_request("GET", f"/v1.0/users/{TUYA_UID}/devices")
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    if not data.get("success"):
        return jsonify({"error": data}), 500
    devices = []
    for d in data.get("result", []):
        devices.append({
            "id": d.get("id"),
            "name": d.get("name"),
            "online": d.get("online", False),
            "category": d.get("category"),
        })
    return jsonify({"devices": devices})


@app.route("/api/devices", methods=["POST"])
def api_devices():
    if not _check_api_key():
        return jsonify({"error": "unauthorized"}), 401
    ids = request.json.get("ids", [])
    result = {}
    for dev_id in ids:
        try:
            data = _signed_request("GET", f"/v1.0/devices/{dev_id}")
            if data.get("success"):
                info = data["result"]
                is_online = bool(info.get("online", False))
                status_list = info.get("status", [])
                value = False
                for s in status_list:
                    if s["code"] in ("switch_1", "switch", "switch_led"):
                        value = bool(s["value"])
                result[dev_id] = {"online": is_online, "value": value}
            else:
                result[dev_id] = {"online": False, "value": False}
        except Exception:
            result[dev_id] = {"online": False, "value": False}
    return jsonify({"devices": result})


def _find_switch_code(device_id):
    """Find the right boolean on/off dp code for this specific device."""
    info = _signed_request("GET", f"/v1.0/devices/{device_id}")
    if not info.get("success"):
        return "switch_1"
    status_list = info["result"].get("status", [])
    preferred = ["switch_1", "switch", "switch_led", "switch_1_1"]
    for code in preferred:
        if any(s["code"] == code for s in status_list):
            return code
    for s in status_list:
        if isinstance(s.get("value"), bool) and s["code"].startswith("switch"):
            return s["code"]
    for s in status_list:
        if isinstance(s.get("value"), bool):
            return s["code"]
    return "switch_1"


@app.route("/api/devices/<device_id>/switch", methods=["POST"])
def api_switch(device_id):
    if not _check_api_key():
        return jsonify({"error": "unauthorized"}), 401
    value = bool(request.json.get("value"))
    try:
        code = _find_switch_code(device_id)
    except Exception:
        code = "switch_1"
    body = f'{{"commands":[{{"code":"{code}","value":{str(value).lower()}}}]}}'
    data = _signed_request("POST", f"/v1.0/devices/{device_id}/commands", body)
    return jsonify(data)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5055)))
