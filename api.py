
"""
SiteShield - Security Decision API

Authenticates registered websites and analyses incoming requests
using rule-based detection and machine learning.
"""

from flask import Blueprint, request, jsonify

from keys import verify_api_key
from rules import check_request
from ml_scorer import score


# Create an API blueprint
api = Blueprint("siteshield_api", __name__)


# Initial prototype threshold.
# This value must be calibrated using model testing.
DEFAULT_ML_THRESHOLD = 6.0

# Website-specific thresholds (kept in memory for this prototype)
ML_THRESHOLDS = {}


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
    """Analyse a request using rules and machine learning."""

    # Step 1: Check the request using existing rules
    rule_result = check_request(request_text)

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
    threshold = ML_THRESHOLDS.get(
        website_id,
        DEFAULT_ML_THRESHOLD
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
