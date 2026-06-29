from flask import Flask, request, jsonify
import hashlib, hmac, json, os
from datetime import datetime

app = Flask(__name__)
SECRET_SALT  = "ultramacro_v1_salt_x9q2"
ADMIN_KEY    = "Robinisda1#"
ADMIN_TOKEN  = os.environ.get("ADMIN_TOKEN", "change_this_please")
KEY_STORE    = "keys.json"

def _load(): return json.load(open(KEY_STORE)) if os.path.exists(KEY_STORE) else {}
def _save(k): json.dump(k, open(KEY_STORE,"w"), indent=2)

def gen_key(hwid):
    raw = f"{hwid}:{SECRET_SALT}:ultramacro"
    d = hmac.new(SECRET_SALT.encode(), raw.encode(), hashlib.sha256).hexdigest().upper()[:16]
    return f"{d[0:4]}-{d[4:8]}-{d[8:12]}-{d[12:16]}"

@app.route("/api/validate", methods=["POST"])
def validate():
    data = request.get_json(silent=True) or {}
    key, hwid = data.get("key","").strip(), data.get("hwid","").strip()
    if not key or not hwid: return jsonify({"valid":False,"message":"Missing fields."}), 400
    if key == ADMIN_KEY: return jsonify({"valid":True,"message":"Admin key accepted."})
    keys = _load()
    if key in keys:
        return jsonify({"valid": keys[key]["hwid"]==hwid, "message":"Key valid." if keys[key]["hwid"]==hwid else "Key registered to a different device."})
    return jsonify({"valid":False,"message":"Key not found. Visit the website to get your key."})

@app.route("/api/generate", methods=["POST"])
def generate():
    data = request.get_json(silent=True) or {}
    if data.get("admin_token") != ADMIN_TOKEN: return jsonify({"error":"Unauthorized"}), 403
    hwid = data.get("hwid","").strip()
    if not hwid: return jsonify({"error":"Missing HWID"}), 400
    key = gen_key(hwid); keys = _load()
    if key not in keys: keys[key]={"hwid":hwid,"created_at":datetime.now().isoformat(),"note":data.get("note","")}; _save(keys)
    return jsonify({"key":key,"hwid":hwid})

@app.route("/api/revoke", methods=["POST"])
def revoke():
    data = request.get_json(silent=True) or {}
    if data.get("admin_token") != ADMIN_TOKEN: return jsonify({"error":"Unauthorized"}), 403
    keys = _load(); key = data.get("key","").strip()
    if key in keys: del keys[key]; _save(keys); return jsonify({"message":f"Key {key} revoked."})
    return jsonify({"error":"Key not found."}), 404

@app.route("/api/keys")
def list_keys():
    if request.args.get("admin_token") != ADMIN_TOKEN: return jsonify({"error":"Unauthorized"}), 403
    return jsonify(_load())

@app.route("/")
def index(): return "UltraMacro License Server running."

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT",5000)))
