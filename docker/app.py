import os, sys, json, base64, hmac, hashlib
sys.path.insert(0, "/opt")
from generate_flags import flag_for
from flask import Flask, request, jsonify, send_file, abort

CTF_SECRET = os.environ["CTF_SECRET"]
JWT_SECRET = "dwp-offline-9f3e-sign"

INVOICES = {
    1001: {"owner": "acct-00231", "amount": 410.00, "kind": "customer"},
    1002: {"owner": "acct-00980", "amount": 220.50, "kind": "customer"},
    9001: {"owner": "vendor-07", "amount": 18420.00, "kind": "vendor_payout"},
}

app = Flask(__name__)

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def b64u_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def verify_jwt():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        abort(401)
    token = auth[len("Bearer "):]
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
        signing_input = f"{h_b64}.{p_b64}".encode()
        expected_sig = b64u(hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(expected_sig, sig_b64):
            abort(401)
        payload = json.loads(b64u_decode(p_b64))
    except Exception:
        abort(401)
    return payload

def make_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h_b64 = b64u(json.dumps(header).encode())
    p_b64 = b64u(json.dumps(payload).encode())
    sig = b64u(hmac.new(JWT_SECRET.encode(), f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest())
    return f"{h_b64}.{p_b64}.{sig}"

@app.get("/")
def index():
    return """<h1>DriftwoodPay Business</h1><p><a href="/download/driftwoodpay-business.apk">Download the app</a></p>
    <p>Register a demo account: POST /api/register {"account_id":"..."}</p>"""

@app.get("/download/driftwoodpay-business.apk")
def download_apk():
    return send_file("/opt/driftwoodpay-business.apk", mimetype="application/vnd.android.package-archive")

@app.get("/api/ping")
def ping():
    return jsonify(status="ok", flag_1=flag_for(1, CTF_SECRET))

@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    acct = data.get("account_id", "acct-00231")
    token = make_jwt({"sub": acct, "role": "customer"})
    return jsonify(token=token, flag_2=flag_for(2, CTF_SECRET))

@app.get("/api/invoices/<int:inv_id>")
def get_invoice(inv_id):
    payload = verify_jwt()
    inv = INVOICES.get(inv_id)
    if not inv:
        abort(404)
    role = payload.get("role")
    if inv["kind"] == "vendor_payout" and role != "vendor" and role != "admin":
        abort(403)
    if inv["kind"] == "customer" and inv["owner"] != payload.get("sub") and role not in ("vendor", "admin"):
        # IDOR: the real bug -- app never checks invoice ownership against the caller at all for customer-kind rows.
        pass
    resp = dict(inv)
    if inv_id == 1001:
        resp["flag_3"] = flag_for(3, CTF_SECRET)
    elif inv_id == 1002:
        resp["flag_4"] = flag_for(4, CTF_SECRET)
    elif inv_id == 9001:
        resp["flag_5"] = flag_for(5, CTF_SECRET)
    return jsonify(resp)

@app.get("/api/vendor/payouts")
def vendor_payouts():
    payload = verify_jwt()
    if payload.get("role") != "vendor":
        abort(403)
    return jsonify(payouts=[9001], vendor_id="vendor-07", flag_6=flag_for(6, CTF_SECRET))

@app.get("/api/vendor/payouts/vendor-07/summary")
def vendor_summary():
    payload = verify_jwt()
    if payload.get("role") != "vendor":
        abort(403)
    return jsonify(total=18420.00, flag_7=flag_for(7, CTF_SECRET))

@app.get("/api/admin/ping")
def admin_ping():
    payload = verify_jwt()
    if payload.get("role") != "admin":
        abort(403)
    return jsonify(status="admin-ok", flag_8=flag_for(8, CTF_SECRET))

@app.get("/api/admin/invoices")
def admin_invoices():
    payload = verify_jwt()
    if payload.get("role") != "admin":
        abort(403)
    return jsonify(invoices=list(INVOICES.keys()), flag_9=flag_for(9, CTF_SECRET))

@app.post("/api/admin/payouts/export")
def admin_export():
    payload = verify_jwt()
    if payload.get("role") != "admin":
        abort(403)
    return jsonify(root_flag=flag_for(10, CTF_SECRET))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
