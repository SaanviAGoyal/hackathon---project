from rules import check_request
from ml_scorer import score

request = input("Enter a request: ")
suspicious = check_request(request)["suspicious"] or score(request) >= 5
print("suspicious" if suspicious else "normal")
