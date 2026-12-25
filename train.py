import pandas as pd
import joblib
from urllib.parse import unquote_plus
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

model = make_pipeline(
    TfidfVectorizer(analyzer="char", ngram_range=(2, 4), max_features=30000),
    LogisticRegression(max_iter=1000, class_weight="balanced"))
model.fit(X_train, y_train)
print(classification_report(y_test, model.predict(X_test),
                            target_names=["normal", "attack"]))

tests = ["/blog?id=7",
         "/login?user=' OR '1'='1",
         "/search?q=<script>alert(1)</script>"]
for t, result in zip(tests, model.predict(tests)):
    print(t, "->", "suspicious" if result else "normal")

joblib.dump(model, "model.joblib")