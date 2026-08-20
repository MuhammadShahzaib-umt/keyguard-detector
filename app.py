"""
KeyGuard — local keylogger detector for Windows.

Runs a small local web server (127.0.0.1 only — never exposed to your
network) and opens a dashboard in your default browser. All scanning
happens on your machine; nothing is sent anywhere.

Run:
    python app.py
or double-click run.bat
"""

import threading
import time
import webbrowser

from flask import Flask, Response, jsonify, render_template

import detector

app = Flask(__name__)

PORT = 7891
_last_scan = {"data": None}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan")
def api_scan():
    results = detector.run_full_scan()
    _last_scan["data"] = results
    return jsonify(results)


@app.route("/api/export")
def api_export():
    data = _last_scan["data"] or detector.run_full_scan()
    report = detector.build_text_report(data)
    return Response(
        report,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment; filename=keyguard-report.txt"},
    )


def _open_browser():
    time.sleep(1.2)
    try:
        webbrowser.open(f"http://127.0.0.1:{PORT}")
    except Exception:
        pass


if __name__ == "__main__":
    threading.Thread(target=_open_browser, daemon=True).start()
    print(f"KeyGuard running at http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    app.run(host="127.0.0.1", port=PORT, debug=False)
