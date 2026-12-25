import joblib
import re
from urllib.parse import unquote_plus

model = joblib.load("model.joblib")
request = input("Enter a request: ")
text = unquote_plus(request)
rule_hit = re.search(r"<script|javascript:|onerror\s*=", text, re.IGNORECASE)
suspicious = rule_hit or model.predict([text])[0]
print("suspicious" if suspicious else "normal")