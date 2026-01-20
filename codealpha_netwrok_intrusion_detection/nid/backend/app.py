import os
import time
import threading
import subprocess
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO
import eventlet

eventlet.monkey_patch()

app = Flask(__name__)
CORS(app)

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")

ALERT_FILE = "/var/log/snort/alert"
snort_process = None


# -------------------- IDS CONTROL --------------------

@app.route("/start", methods=["POST"])
def start_snort():
    global snort_process
    if snort_process is None:
        try:
            snort_process = subprocess.Popen(
                ["snort", "-A", "fast",
                 "-c", "/etc/snort/snort.conf", "-i", "eth0"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            return jsonify({"status": "Snort started"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    return jsonify({"status": "Snort already running"})


@app.route("/stop", methods=["POST"])
def stop_snort():
    global snort_process
    if snort_process:
        snort_process.terminate()
        snort_process = None
        return jsonify({"status": "Snort stopped"})
    return jsonify({"status": "Snort not running"})


@app.route("/block", methods=["POST"])
def block_ip():
    ip = request.json.get("ip")
    if ip:
        subprocess.call(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
        return jsonify({"status": f"{ip} blocked"})
    return jsonify({"status": "Invalid IP"}), 400


# -------------------- ALERT CLASSIFICATION --------------------

def classify_alert(alert):
    alert_l = alert.lower()

    if "icmp" in alert_l or "ping" in alert_l:
        return "ICMP", "LOW"
    elif "nmap" in alert_l or "scan" in alert_l:
        return "TCP", "MEDIUM"
    elif "ssh" in alert_l or "brute" in alert_l:
        return "TCP", "HIGH"
    elif "udp" in alert_l:
        return "UDP", "MEDIUM"
    else:
        return "OTHER", "LOW"


# -------------------- LIVE ALERT READER --------------------

def tail_alerts():
    last_size = 0

    while True:
        try:
            if os.path.exists(ALERT_FILE):
                size = os.path.getsize(ALERT_FILE)

                if size > last_size:
                    with open(ALERT_FILE, "r") as f:
                        f.seek(last_size)
                        new_data = f.read()

                        protocol, severity = classify_alert(new_data)

                        socketio.emit("alert", {
                            "message": new_data,
                            "protocol": protocol,
                            "severity": severity,
                            "timestamp": time.strftime("%H:%M:%S")
                        })

                    last_size = size
        except Exception as e:
            print("Alert read error:", e)

        time.sleep(1)


# -------------------- SOCKET EVENTS --------------------

@socketio.on("connect")
def handle_connect():
    print("🟢 Client connected")


@socketio.on("disconnect")
def handle_disconnect():
    print("🔴 Client disconnected")


# -------------------- MAIN --------------------

if __name__ == "__main__":
    threading.Thread(target=tail_alerts, daemon=True).start()
    print("🚀 Starting NIDS Backend on port 5000")
    socketio.run(app, host="0.0.0.0", port=5000)
