"""API key management for SiteShield (hackathon prototype).

Rule: the secret API key is never printed, logged or stored.
Only its SHA-256 hash is stored.
"""

import hashlib  # gives us SHA-256
import hmac     # gives us a safe way to compare two hashes
import os
import secrets  # gives us secure random values
import unittest # Python's built-in testing tool

from postgrest.exceptions import APIError
from supabase import create_client

_client = None  # created on first use


def _table():
    """Return the "websites" table in Supabase."""
    global _client
    if _client is None:
        url = os.environ.get("SUPABASE_URL")
        key = os.environ.get("SUPABASE_SECRET_KEY")
        if not url or not key:
            raise RuntimeError("Set SUPABASE_URL and SUPABASE_SECRET_KEY")
        _client = create_client(url, key)
    return _client.table("websites")


def generate_api_key():
    """Create a new random secret API key."""
    # 32 random bytes, turned into text that is safe to copy and paste
    return secrets.token_urlsafe(32)


def hash_api_key(api_key):
    """Turn an API key into its SHA-256 hash (a fingerprint)."""
    # Refuse anything that is not text, or is empty
    if not isinstance(api_key, str) or not api_key:
        # The message must never include the key itself
        raise ValueError("API key is missing or invalid")
    # SHA-256 works on bytes, so encode the text first
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def register_website(website_id, api_key_hash):
    """Save a website ID together with the hash of its API key."""
    if not isinstance(website_id, str) or not website_id.strip():
        raise ValueError("Website ID is missing or invalid")

    # A SHA-256 hash is always 64 characters, using only 0-9 and a-f.
    # This check also stops someone saving the raw key by mistake.
    if (not isinstance(api_key_hash, str)
            or len(api_key_hash) != 64
            or any(char not in "0123456789abcdef" for char in api_key_hash)):
        raise ValueError("API key hash is missing or invalid")

    # The primary key stops anyone silently replacing a website's key
    try:
        _table().insert({"website_name": website_id,
                         "api_key_hash": api_key_hash}).execute()
    except APIError as error:
        if error.code == "23505":  # duplicate primary key
            raise ValueError("Website is already registered") from None
        raise


def verify_api_key(website_id, api_key):
    """Return True only if this key belongs to this website."""
    # Reject a missing website ID or one that is not text
    if not isinstance(website_id, str):
        return False

    # Look up the saved hash (None if the website is unknown)
    rows = (_table().select("api_key_hash")
            .eq("website_name", website_id).execute().data)
    if not rows:
        return False
    stored_hash = rows[0]["api_key_hash"]

    try:
        provided_hash = hash_api_key(api_key)
    except ValueError:
        # Covers missing keys, non-text keys and unreadable characters
        return False

    # Compare in a way that does not leak information through timing
    return hmac.compare_digest(stored_hash, provided_hash)


# ---------------------------- TESTS ----------------------------
# We use assertTrue / assertFalse on purpose: if a test fails,
# these do not print the secret key.

class FakeTable:
    """Stands in for Supabase, so tests never touch real data."""

    def __init__(self):
        self.rows = {}

    def insert(self, row):
        if row["website_name"] in self.rows:
            raise APIError({"code": "23505", "message": "duplicate"})
        self.rows[row["website_name"]] = row["api_key_hash"]
        return self

    def select(self, _column):
        return self

    def eq(self, _column, name):
        self.data = ([{"api_key_hash": self.rows[name]}]
                     if name in self.rows else [])
        return self

    def execute(self):
        return self


class ApiKeyTests(unittest.TestCase):

    def setUp(self):
        """Runs before each test: start fresh with one website."""
        global _table
        real_table = _table
        self.table = FakeTable()
        _table = lambda: self.table

        def restore():
            global _table
            _table = real_table

        self.addCleanup(restore)
        self.api_key = generate_api_key()
        register_website("site-1", hash_api_key(self.api_key))

    def test_valid_key(self):
        """The correct key is accepted."""
        self.assertTrue(verify_api_key("site-1", self.api_key))

    def test_invalid_key(self):
        """A wrong key is rejected."""
        self.assertFalse(verify_api_key("site-1", "wrong-key"))
        self.assertFalse(verify_api_key("site-1", 12345))

    def test_missing_key(self):
        """No key, or an empty key, is rejected."""
        self.assertFalse(verify_api_key("site-1", None))
        self.assertFalse(verify_api_key("site-1", ""))

    def test_unknown_or_missing_website(self):
        """A good key fails for a website that is not registered."""
        self.assertFalse(verify_api_key("site-2", self.api_key))
        self.assertFalse(verify_api_key(None, self.api_key))

    def test_key_of_another_website(self):
        """One website's key does not work for another website."""
        register_website("site-2", hash_api_key(generate_api_key()))
        self.assertFalse(verify_api_key("site-2", self.api_key))

    def test_keys_are_unique(self):
        """Two generated keys are different."""
        self.assertTrue(generate_api_key() != generate_api_key())

    def test_raw_key_is_not_stored(self):
        """Storage holds the hash, not the secret key."""
        stored = self.table.rows["site-1"]
        self.assertTrue(stored != self.api_key)
        with self.assertRaises(ValueError):
            register_website("site-3", self.api_key)

    def test_duplicate_website(self):
        """Registering the same website twice is refused."""
        with self.assertRaises(ValueError):
            register_website("site-1", hash_api_key("another-key"))


# Run the tests only when this file is run directly, not when imported
if __name__ == "__main__":
    unittest.main()
