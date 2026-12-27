"""Rule-based detection of suspicious website requests for SiteShield.

The request is only read as text. It is never executed, printed or stored.
"""

import re        # pattern matching (regular expressions)
import unittest  # Python's built-in testing tool
from urllib.parse import unquote_plus  # turns "%3C" back into "<"

# Very long requests are not scanned, so checking stays fast
MAX_LENGTH = 8000

# Each rule is: (name, reason, pattern).
# Requests are made lowercase first, so patterns are lowercase.
RULES = [
    (
        "sql_injection",
        "Looks like an attempt to change a database query",
        # "union select", "or 1=1", or "; drop table"
        r"\bunion\s+(all\s+)?select\b"
        r"|\bor\s+['\"]?(\w+)['\"]?\s*=\s*['\"]?\2\b"
        r"|;\s*drop\s+table\b",
    ),
    (
        "cross_site_scripting",
        "Looks like an attempt to inject a script into a web page",
        # "<script", "javascript:", or an event such as <img onerror=
        r"<\s*script\b"
        r"|javascript\s*:"
        r"|<[^<>]*\bon(error|load|click|mouseover|focus)\s*=",
    ),
    (
        "path_traversal",
        "Looks like an attempt to leave the website's folder",
        # "../" or "..\"
        r"\.\.[/\\]",
    ),
    (
        "command_injection",
        "Looks like an attempt to run a system command",
        # A separator followed by a command name, or "$(command".
        # (?![\w=-]) means "&id=5" is NOT treated as the command "id".
        r"([;&|\n]|\$\()\s*(cat|ls|id|whoami|rm|wget|curl|bash|sh|powershell)(?![\w=-])",
    ),
    (
        "sensitive_file_access",
        "Asks for a file that should stay private",
        r"/\.env\b|/\.git/|/etc/passwd\b",
    ),
]


def make_result(suspicious, matched_rule, reason):
    """Build the answer dictionary, always in the same shape."""
    return {
        "suspicious": suspicious,
        "matched_rule": matched_rule,
        "reason": reason,
    }


def decode_request(request):
    """Undo URL encoding and make the text lowercase."""
    # Decode twice, because a request can be encoded twice to hide text
    for _ in range(2):
        request = unquote_plus(request)
    return re.sub(r"/\*.*?\*/", " ", request.lower())


def check_request(request):
    """Check one request string against all the rules."""
    # Input we cannot check is flagged, not silently trusted.
    # Reasons never include the request, which may hold private data.
    if not isinstance(request, str) or not request.strip():
        return make_result(True, "invalid_input", "Request is missing, empty or not text")

    if len(request) > MAX_LENGTH:
        return make_result(True, "request_too_long", "Request is too long to check")

    text = decode_request(request)

    # Try the rules in order and stop at the first match
    for name, reason, pattern in RULES:
        if re.search(pattern, text):
            return make_result(True, name, reason)

    return make_result(False, None, "No suspicious pattern found")


# ---------------------------- TESTS ----------------------------
# The examples are harmless text. Nothing here is ever executed.

class RuleTests(unittest.TestCase):

    def test_normal_requests(self):
        """Everyday requests are not flagged."""
        examples = [
            "GET /",
            "GET /products?id=5&cat=shoes",
            "GET /search?q=union+jack+flag",
            "GET /blog/javascript-tutorial",
            "POST /contact name=Asha&message=Hello",
        ]
        for example in examples:
            with self.subTest(example=example):
                result = check_request(example)
                self.assertFalse(result["suspicious"])
                self.assertIsNone(result["matched_rule"])

    def test_suspicious_requests(self):
        """Each suspicious example matches the expected rule."""
        examples = [
            ("GET /item?id=1 UNION SELECT name FROM users", "sql_injection"),
            ("GET /login?user=' OR '1'='1", "sql_injection"),
            ("GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E", "cross_site_scripting"),
            ("GET /page?x=<img src=a onerror=alert(1)>", "cross_site_scripting"),
            ("GET /download?file=%252e%252e%252fsecret.txt", "path_traversal"),
            ("GET /ping?host=example.com;whoami", "command_injection"),
            ("GET /.env", "sensitive_file_access"),
        ]
        for example, rule in examples:
            with self.subTest(rule=rule):
                result = check_request(example)
                self.assertTrue(result["suspicious"])
                self.assertEqual(result["matched_rule"], rule)

    def test_invalid_inputs(self):
        """Bad input is handled without crashing."""
        for example in [None, "", "   ", 123, ["GET /"], b"GET /"]:
            with self.subTest(example=example):
                result = check_request(example)
                self.assertTrue(result["suspicious"])
                self.assertEqual(result["matched_rule"], "invalid_input")

    def test_too_long_request(self):
        """Oversized requests are flagged."""
        result = check_request("a" * (MAX_LENGTH + 1))
        self.assertEqual(result["matched_rule"], "request_too_long")


# Run the tests only when this file is run directly, not when imported
if __name__ == "__main__":
    unittest.main()
