"""
SiteShield - Security Decision API

Authenticates registered websites and analyses incoming requests
using rule-based detection and machine learning.
"""

import time
from collections import defaultdict, deque

from flask import Blueprint, request, jsonify, session

from keys import verify_api_key
from rules import ENABLED_THREATS, check_request
from ml_scorer import score


# Create an API blueprint
api = Blueprint("siteshield_api", __name__)


# Initial prototype threshold.
# This value must be calibrated using model testing.
DEFAULT_ML_THRESHOLD = 6.0

# Website-specific thresholds (kept in memory for this prototype)
ML_THRESHOLDS = {}

# main.py sets this to a function that returns a website's saved settings
SETTINGS_PROVIDER = None

# Last 50 checks for each website (kept in memory, cleared on restart)
LOGS = defaultdict(lambda: deque(maxlen=50))

# Dashboard checkbox -> rule category in rules.py
TOGGLES = {
    "block_sqli": "sql_injection",
    "block_xss": "cross_site_scripting",
    "block_path_traversal": "path_traversal",
}


def set_ml_threshold(website_id, threshold):
    """Set the ML blocking threshold for a registered website."""

    if not isinstance(website_id, str) or not website_id.strip():
        raise ValueError("Invalid website ID.")

    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ValueError("Threshold must be a number.")

    if not 0 <= threshold <= 10:
        raise ValueError("Threshold must be between 0 and 10.")

    ML_THRESHOLDS[website_id] = float(threshold)


def analyze_request(request_text, website_id):
    """Analyse a request, following the website's saved settings."""
    settings = SETTINGS_PROVIDER(website_id) if SETTINGS_PROVIDER else {}
    result = detect(request_text, website_id, settings)

    # Monitor mode: record what would be blocked, but let it through
    if settings.get("mode") == "monitor" and result["decision"] == "BLOCK":
        print("MONITOR:", website_id, "would block:", result["reason"])
        result["decision"] = "ALLOW"
        result["reason"] = "Monitor mode, would have blocked: " + result["reason"]

    LOGS[website_id].appendleft({
        "time": time.strftime("%H:%M:%S"),
        "request": request_text[:200],
        "decision": result["decision"],
        "reason": result["reason"],
    })

    return result


def detect(request_text, website_id, settings):
    """Run the rules and machine learning."""

    # Step 1: Check the request using existing rules
    enabled = dict(ENABLED_THREATS)
    for setting, threat in TOGGLES.items():
        enabled[threat] = settings.get(setting, True)
    rule_result = check_request(request_text, enabled)

    if rule_result["suspicious"]:
        return {
            "decision": "BLOCK",
            "reason": rule_result["reason"],
            "matched_rule": rule_result["matched_rule"],
            "ml_score": None
        }

    # Step 2: Calculate ML threat score
    ml_score = score(request_text)

    # Step 3: Get website-specific threshold
    threshold = settings.get(
        "ml_threshold",
        ML_THRESHOLDS.get(website_id, DEFAULT_ML_THRESHOLD)
    )

    # Step 4: Make the security decision
    if ml_score >= threshold:
        return {
            "decision": "BLOCK",
            "reason": "ML threat score exceeded the configured threshold.",
            "matched_rule": None,
            "ml_score": ml_score
        }

    return {
        "decision": "ALLOW",
        "reason": "No blocking rule or ML threshold was triggered.",
        "matched_rule": None,
        "ml_score": ml_score
    }


@api.route("/api/logs", methods=["GET"])
def logs_endpoint():
    """Recent checks for the logged-in website only."""
    website_id = session.get("website_id")
    if not website_id:
        return jsonify({"error": "Authentication required."}), 401
    return jsonify({"logs": list(LOGS.get(website_id, []))}), 200


@api.route("/api/v1/analyze", methods=["POST"])
def analyze_endpoint():

    # Step 1: Read incoming JSON
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON request."}), 400

    website_id = data.get("website_id")
    request_text = data.get("request")

    # Step 2: Validate required information
    if not isinstance(website_id, str) or not website_id.strip():
        return jsonify({"error": "Website ID is required."}), 400

    if not isinstance(request_text, str) or not request_text.strip():
        return jsonify({"error": "Request text is required."}), 400

    # Step 3: Verify website API key
    api_key = request.headers.get("X-SiteShield-Key")
    print("WEBSITE ID RECEIVED:", website_id)
    print("API KEY RECEIVED:", bool(api_key))
    print("KEY VERIFIED:", verify_api_key(website_id, api_key))

    if not verify_api_key(website_id, api_key):
        return jsonify({"error": "Invalid API key."}), 401

    # Step 4: Analyse the request
    try:
        result = analyze_request(request_text, website_id)

    except Exception:
        # Do not allow unchecked requests because detection failed.
        return jsonify({
            "decision": "BLOCK",
            "reason": "Security analysis could not be completed."
        }), 503

    # Step 5: Return the security decision
    return jsonify(result), 200