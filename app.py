# temporary server
from pathlib import Path
from flask import Flask, request, abort, send_from_directory
from ml_scorer import score
from rules import check_request

BASE = Path(__file__).parent
app = Flask(__name__, static_folder=None)

@app.before_request
def protect_site():
    url = request.full_path.rstrip("?")
    if check_request(url)["suspicious"]:
        abort(403)
    if request.query_string:
        print("ML score:", score(url))  # for information only, never blocks

@app.route("/")
@app.route("/index.html")
def home():
    return send_from_directory(BASE, "index.html")

@app.route("/dashboard.html")
def dashboard():
    return send_from_directory(BASE, "dashboard.html")

if __name__ == "__main__":
    app.run()
