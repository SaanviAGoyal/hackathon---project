# hackathon-project
# SiteShield
Detects suspicious web requests using rules and machine learning.

## Setup
pip install -r requirements.txt

## Run
python app.py, then open http://127.0.0.1:5000

## Retrain (optional)
Place these in the project folder, then run python train.py:
- dataset_capec_combine.csv (SR-BH 2020)
- normalTrafficTraining.txt (CSIC 2010: https://www.tic.itefi.csic.es/dataset/)

## Status
Rules block suspicious requests. The ML model gives a score only.
The dashboard shows sample data.
Status: front end and model built, backend in progress
