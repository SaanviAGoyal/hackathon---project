# hackathon-project
# SiteShield
Detects suspicious web requests using rules and machine learning.

## Setup
pip install -r requirements.txt

## Run
Set these first (Windows PowerShell):

    $env:SUPABASE_URL="your-project-url"
    $env:SUPABASE_SECRET_KEY="your-secret-key"
    $env:SITESHIELD_DEMO_KEY="any-long-random-text"
    $env:FLASK_SECRET_KEY="another-long-random-text"

Then run `python main.py` and open http://127.0.0.1:5000

## Retrain (optional)
Place these in the project folder, then run python train.py:
- dataset_capec_combine.csv (SR-BH 2020)
- normalTrafficTraining.txt (CSIC 2010: https://www.tic.itefi.csic.es/dataset/)

## Status
Working prototype. Rules and the ML score can both block requests.
The dashboard shows recent checks (kept in memory, cleared on restart).