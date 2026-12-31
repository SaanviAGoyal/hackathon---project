import os
from keys import register_website, hash_api_key, verify_api_key
from pathlib import Path
from flask import Flask, request, abort, send_from_directory
from rules import check_request
from api import api
from proxy import proxy


BASE = Path(__file__).parent

# Create Flask application
app = Flask(__name__, static_folder=None)

# Connect the security API
app.register_blueprint(api)
# Connect the reverse proxy
app.register_blueprint(proxy)
# Register demo customer website
DEMO_WEBSITE_ID = "demo-site"

demo_api_key = os.environ.get("SITESHIELD_DEMO_KEY")

if not demo_api_key:
    raise RuntimeError("Demo API key is not configured.")

# The database remembers the site, so register it only the first time
try:
    register_website(DEMO_WEBSITE_ID, hash_api_key(demo_api_key))
except ValueError:
    pass  # already registered
print(
    "DEMO KEY REGISTRATION:",
    verify_api_key(DEMO_WEBSITE_ID, demo_api_key)
)

# Check requests reaching the temporary frontend server
@app.before_request
def protect_site():

    # Let the security API perform its own analysis
    if request.path.startswith("/api/") or request.path == "/proxy":
        return None

    url = request.full_path.rstrip("?")

    # Check request using rule-based detection
    result = check_request(url)

    if result["suspicious"]:
        abort(403)


# Homepage
@app.route("/")
@app.route("/index.html")
def home():
    return send_from_directory(BASE, "index.html")


# Dashboard
@app.route("/dashboard.html")
def dashboard():
    return send_from_directory(BASE, "dashboard.html")


if __name__ == "__main__":
    app.run()
