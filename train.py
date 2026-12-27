import pandas as pd
import joblib
from urllib.parse import unquote_plus, urlsplit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

df = pd.read_csv("dataset_capec_combine.csv").dropna(subset=["text", "category"])
df["url"] = [unquote_plus((str(t).split() + [""])[1]) for t in df["text"]]
df = df.drop_duplicates(subset="url").sample(frac=1, random_state=42).head(100000)
attack = (df["category"] != "Normal").astype(int)

X_train, X_test, y_train, y_test = train_test_split(
    df["url"], attack, test_size=0.2, random_state=42)

# normal addresses like the ones on your site (add more here)
extra = [
    "/", "/index.html", "/dashboard.html", "/favicon.ico",
    "/about.html", "/contact.html", "/?utm_source=linkedin",
    "/?ref=github", "/search?q=shoes", "/search?q=python+course",
    "/blog?id=7", "/blog?id=12", "/products?id=5&cat=shoes",
    "/products?id=8&cat=bags",
]
words = ["red dress", "blue shirt", "phone cover", "study table",
         "web design", "running shoes", "story books", "gift ideas"]
extra += [f"/search?q={w}" for w in words]
names = ["asha", "rahul", "neha", "arjun", "meera", "kabir"]
extra += [f"/profile?user={n}" for n in names]
topics = ["how to select a course", "select best laptop",
          "student union events", "trade union history",
          "how to choose a team leader"]
extra += [f"/search?q={t}" for t in topics]
extra = [unquote_plus(u) for u in extra] * 20

# normal requests from CSIC 2010
csic = set()
with open("normalTrafficTraining.txt", encoding="latin-1") as f:
    for line in f:
        if line.startswith("GET "):
            u = urlsplit(line.split()[1])
            path = u.path + ("?" + u.query if u.query else "")
            csic.add(unquote_plus(path))

normal = extra + sorted(csic)
X_train = pd.concat([X_train, pd.Series(normal)])
y_train = pd.concat([y_train, pd.Series([0] * len(normal))])

# script attacks (label 1)
xss = [
    "/search?q=<script>alert(1)</script>",
    "/search?q=<script>confirm(1)</script>",
    "/find?term=<script>prompt(1)</script>",
    "/?name=<script>document.cookie</script>",
    "/item?v=<script src=//evil.example/x.js></script>",
    "/blog?id=<img src=x onerror=alert(1)>",
    "/page?x=<svg onload=alert(1)>",
    "/view?d=<body onload=confirm(1)>",
    "/go?url=javascript:alert(1)",
    "/a?b=\"><script>alert(1)</script>",
] * 60
X_train = pd.concat([X_train, pd.Series(xss)])
y_train = pd.concat([y_train, pd.Series([1] * len(xss))])

model = make_pipeline(
    TfidfVectorizer(analyzer="char", ngram_range=(2, 4), max_features=30000),
    LogisticRegression(max_iter=1000, class_weight="balanced"))
model.fit(X_train, y_train)
print(classification_report(y_test, model.predict(X_test),
                            target_names=["normal", "attack"]))

tests = ["/", "/dashboard.html", "/search?q=red+dress", "/blog?id=31",
         "/login?user=' OR '1'='1",
         "/search?q=<script>alert(1)</script>",
         "/search?q=green+bag",
         "/find?term=<script>confirm(2)</script>",
         "/shop?item=<script>fetch('/x')</script>",
         "/products?id=5&cat=shoes"]
for t in tests:
    result = model.predict_proba([unquote_plus(t)])[0][1] * 10
    print(t, "->", round(float(result), 1))

joblib.dump(model, "model.joblib")