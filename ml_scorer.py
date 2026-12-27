from httpcore import request
import joblib
from urllib.parse import unquote_plus
from pathlib import Path

model = joblib.load(Path(__file__).with_name("model.joblib"))

def score(request):
    if request == "/":
        return 0.0
    probability = model.predict_proba([unquote_plus(request)])[0][1]
    return round(float(probability) * 10, 1)

if __name__ == "__main__":
    print(score("/blog?id=7"))
    print(score("/login?user=' OR '1'='1"))
