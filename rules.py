"""
SiteShield - Rule-Based Threat Detection

Checks incoming website requests for suspicious patterns.
Website owners can enable or disable individual threat categories.

This is a prototype. Some threats require additional server-side
monitoring and cannot be detected from request text alone.
"""

import re
from urllib.parse import unquote_plus


# --------------------------------------------------
# 1. WEBSITE OWNER SETTINGS
# --------------------------------------------------

# True  = check for this threat
# False = skip checking for this threat

ENABLED_THREATS = {
    "sql_injection": True,
    "cross_site_scripting": True,
    "path_traversal": True,
    "command_injection": True,
    "sensitive_file_access": True,
    "csrf": True,
    "ssrf": True,
    "xxe": True,
    "template_injection": True,
    "ldap_injection": True,
    "nosql_injection": True,
    "file_upload_threats": True,
    "authentication_abuse": True,
    "api_abuse": True,
    "request_flooding": True,
    "header_anomalies": True,
    "directory_enumeration": True,
    "session_abuse": True,
    "information_disclosure": True,
    "deserialization": True,
}


# Maximum request length allowed for scanning
MAX_LENGTH = 8000


# --------------------------------------------------
# 2. THREAT LIBRARY
# --------------------------------------------------

# Each threat has:
# definition = what the threat means
# patterns = suspicious patterns to look for
# requires_context = whether additional information is needed

THREATS = {

    "sql_injection": {
        "definition": "Attempts to manipulate database queries.",
        "requires_context": False,
        "patterns": [
            r"\bunion\s+(all\s+)?select\b",
            r"\bor\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?",
            r";\s*drop\s+table\b",
        ]
    },

    "cross_site_scripting": {
        "definition": "Attempts to inject scripts into web pages.",
        "requires_context": False,
        "patterns": [
            r"<\s*script\b",
            r"javascript\s*:",
            r"<[^<>]*\bon(error|load|click|mouseover|focus)\s*=",
        ]
    },

    "path_traversal": {
        "definition": "Attempts to access files outside allowed folders.",
        "requires_context": False,
        "patterns": [
            r"\.\.[/\\]",
        ]
    },

    "command_injection": {
        "definition": "Attempts to make a server interpret input as commands.",
        "requires_context": False,
        "patterns": [
            r"([;&|\n]|\$\()\s*(cat|ls|id|whoami|rm|wget|curl|bash|sh|powershell)(?![\w=-])",
        ]
    },

    "sensitive_file_access": {
        "definition": "Attempts to access private configuration files.",
        "requires_context": False,
        "patterns": [
            r"/\.env\b",
            r"/\.git/",
            r"/etc/passwd\b",
        ]
    },

    "csrf": {
        "definition": "Attempts to make a logged-in user perform an unwanted action.",
        "requires_context": True,
        "patterns": []
    },

    "ssrf": {
        "definition": "Attempts to make a server access an unintended internal resource.",
        "requires_context": True,
        "patterns": []
    },

    "xxe": {
        "definition": "Attempts to exploit unsafe XML processing.",
        "requires_context": False,
        "patterns": [
            r"<!DOCTYPE\b",
            r"<!ENTITY\b",
        ]
    },

    "template_injection": {
        "definition": "Attempts to manipulate server-side templates.",
        "requires_context": False,
        "patterns": [
            r"\{\{.*?\}\}",
            r"\$\{.*?\}",
        ]
    },

    "ldap_injection": {
        "definition": "Attempts to manipulate LDAP directory queries.",
        "requires_context": False,
        "patterns": [
            r"\(\|",
            r"\(&",
        ]
    },

    "nosql_injection": {
        "definition": "Attempts to manipulate NoSQL database queries.",
        "requires_context": False,
        "patterns": [
            r"\$where\b",
            r"\$ne\b",
            r"\$gt\b",
            r"\$regex\b",
        ]
    },

    "file_upload_threats": {
        "definition": "Potentially unsafe file upload activity.",
        "requires_context": True,
        "patterns": []
    },

    "authentication_abuse": {
        "definition": "Repeated or suspicious login attempts.",
        "requires_context": True,
        "patterns": []
    },

    "api_abuse": {
        "definition": "Unusual or excessive use of website APIs.",
        "requires_context": True,
        "patterns": []
    },

    "request_flooding": {
        "definition": "An unusually high number of requests.",
        "requires_context": True,
        "patterns": []
    },

    "header_anomalies": {
        "definition": "Suspicious or malformed HTTP headers.",
        "requires_context": True,
        "patterns": []
    },

    "directory_enumeration": {
        "definition": "Repeated attempts to discover hidden website paths.",
        "requires_context": True,
        "patterns": []
    },

    "session_abuse": {
        "definition": "Suspicious activity involving website sessions.",
        "requires_context": True,
        "patterns": []
    },

    "information_disclosure": {
        "definition": "Attempts to obtain private website information.",
        "requires_context": False,
        "patterns": [
            r"\.env\b",
            r"\.git/config\b",
            r"config\.php\b",
        ]
    },

    "deserialization": {
        "definition": "Potentially unsafe serialized data processing.",
        "requires_context": True,
        "patterns": []
    },
}


# --------------------------------------------------
# 3. HELPER FUNCTIONS
# --------------------------------------------------

def make_result(suspicious, matched_rule, reason):

    return {
        "suspicious": suspicious,
        "matched_rule": matched_rule,
        "reason": reason
    }


def decode_request(request):

    # Decode encoded text twice
    for _ in range(2):
        request = unquote_plus(request)

    # Convert text to lowercase
    return request.lower()


# --------------------------------------------------
# 4. INDIVIDUAL THREAT DETECTION FUNCTIONS
# --------------------------------------------------

def check_length_threat(request):

    if len(request) > MAX_LENGTH:
        return make_result(
            True,
            "request_too_long",
            "Request is too long to scan."
        )

    return None


def check_sql_threat(request):

    return check_patterns(request, "sql_injection")


def check_xss_threat(request):

    return check_patterns(request, "cross_site_scripting")


def check_path_threat(request):

    return check_patterns(request, "path_traversal")


def check_command_threat(request):

    return check_patterns(request, "command_injection")


def check_sensitive_file_threat(request):

    return check_patterns(request, "sensitive_file_access")


def check_xxe_threat(request):

    return check_patterns(request, "xxe")


def check_template_threat(request):

    return check_patterns(request, "template_injection")


def check_ldap_threat(request):

    return check_patterns(request, "ldap_injection")


def check_nosql_threat(request):

    return check_patterns(request, "nosql_injection")


def check_information_disclosure(request):

    return check_patterns(request, "information_disclosure")


# --------------------------------------------------
# 5. COMMON PATTERN CHECKER
# --------------------------------------------------

def check_patterns(request, threat_name):

    threat = THREATS[threat_name]

    for pattern in threat["patterns"]:

        if re.search(pattern, request, re.IGNORECASE):

            return make_result(
                True,
                threat_name,
                threat["definition"]
            )

    return None


# --------------------------------------------------
# 6. MAIN DETECTION ENGINE
# --------------------------------------------------

def check_request(request, enabled_threats=None):

    # Check whether input is valid
    if not isinstance(request, str) or not request.strip():

        return make_result(
            True,
            "invalid_input",
            "Request is missing, empty or not text."
        )

    # Use default settings if no website-specific settings are supplied
    if enabled_threats is None:
        enabled_threats = ENABLED_THREATS

    # Check that the settings are valid
    if not isinstance(enabled_threats, dict):

        return make_result(
            True,
            "invalid_configuration",
            "Threat settings must be a dictionary."
        )

    # Reject unknown threat names or non-boolean settings
    for name, enabled in enabled_threats.items():

        if name not in THREATS or type(enabled) is not bool:

            return make_result(
                True,
                "invalid_configuration",
                "Unknown threat or invalid threat setting."
            )

    # Check request length
    length_result = check_length_threat(request)

    if length_result:
        return length_result

    # Decode and normalize the request
    request = decode_request(request)

    # Each threat is connected to its detection function
    detection_functions = {
        "sql_injection": check_sql_threat,
        "cross_site_scripting": check_xss_threat,
        "path_traversal": check_path_threat,
        "command_injection": check_command_threat,
        "sensitive_file_access": check_sensitive_file_threat,
        "xxe": check_xxe_threat,
        "template_injection": check_template_threat,
        "ldap_injection": check_ldap_threat,
        "nosql_injection": check_nosql_threat,
        "information_disclosure": check_information_disclosure,
    }

    # Check only enabled threats that have request-level detectors
    for threat_name, detection_function in detection_functions.items():

        if enabled_threats.get(threat_name, True):

            result = detection_function(request)

            if result is not None:
                return result

    # No enabled request-level rule matched
    return make_result(
        False,
        None,
        "No suspicious pattern found by the enabled request-level rules."
    )


# --------------------------------------------------
# 7. BASIC TESTS
# --------------------------------------------------

def run_tests():

    # Normal request
    result = check_request("GET /products?id=5")
    assert result["suspicious"] is False

    # Suspicious SQL pattern
    result = check_request("GET /item?id=1 UNION SELECT name")
    assert result["matched_rule"] == "sql_injection"

    # Suspicious script pattern
    result = check_request("GET /page?q=<script>")
    assert result["matched_rule"] == "cross_site_scripting"

    # Suspicious file path
    result = check_request("GET /download?file=../secret.txt")
    assert result["matched_rule"] == "path_traversal"

    # Invalid input
    result = check_request(None)
    assert result["matched_rule"] == "invalid_input"

    # Request too long
    result = check_request("a" * (MAX_LENGTH + 1))
    assert result["matched_rule"] == "request_too_long"

    # Disabled threat should not be checked
    settings = ENABLED_THREATS.copy()
    settings["sql_injection"] = False

    result = check_request(
        "GET /item?id=1 UNION SELECT name",
        settings
    )
    assert result["suspicious"] is False

    # Other enabled threats should still work
    result = check_request(
        "GET /page?q=<script>",
        settings
    )
    assert result["matched_rule"] == "cross_site_scripting"

    print("All tests passed!")


# --------------------------------------------------
# 8. RUN TESTS
# --------------------------------------------------

if __name__ == "__main__":
    run_tests()
