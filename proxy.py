
"""
SiteShield - Proxy Layer

Receives website requests, sends them for
security analysis, and forwards permitted
requests to the customer's backend.
"""

from flask import Blueprint, request, jsonify
import requests

# Create proxy blueprint
proxy = Blueprint("siteshield_proxy", __name__)

# SiteShield API address
SITESHIELD_API = "http://127.0.0.1:5000/api/v1/analyze"


@proxy.route("/proxy", methods=["POST"])
def handle_request():

    # Step 1: Get customer website information
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request data."}), 400

    website_id = data.get("website_id")
    api_key = request.headers.get("X-SiteShield-Key")
    backend_url = data.get("backend_url")
    request_text = data.get("request")

    # Step 2: Validate required information
    if not all(isinstance(value, str) and value.strip()
               for value in [website_id, api_key, backend_url, request_text]):
        return jsonify({"error": "Missing required information."}), 400

    # Step 3: Ask SiteShield API to analyse the request
    try:
        analysis_response = requests.post(
            SITESHIELD_API,
            json={
                "website_id": website_id,
                "request": request_text
            },
            headers={
                "X-SiteShield-Key": api_key
            },
            timeout=5
        )

    except requests.RequestException:
        return jsonify({
            "error": "SiteShield analysis service unavailable."
        }), 503

    # Step 4: Read the security decision
    if analysis_response.status_code != 200:
        return jsonify({
            "decision": "BLOCK",
            "reason": "Security analysis was unsuccessful."
        }), 503

    result = analysis_response.json()

    # Step 5: Block suspicious requests
    if result.get("decision") != "ALLOW":
        return jsonify({
            "decision": "BLOCK",
            "reason": result.get("reason", "Request blocked.")
        }), 403

    # Step 6: Forward permitted request to customer backend
    try:
        backend_response = requests.post(
            backend_url,
            json={"request": request_text},
            timeout=5
        )

    except requests.RequestException:
        return jsonify({
            "error": "Customer backend unavailable."
        }), 502

    # Step 7: Return customer's backend response
    return jsonify({
        "decision": "ALLOW",
        "backend_response": backend_response.json()
    }), backend_response.status_code
