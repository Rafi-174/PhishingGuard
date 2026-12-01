PHISHING GUARD - MACHINE LEARNING ADD-ON (PHASE 1)

WHAT THIS ADDS
- Keeps the current rule-based analyzer.py unchanged.
- Adds train_ml_model.py to train a binary URL classifier from the supplied CSV.
- Adds ml_detector.py to load the trained model and predict a URL.
- Saves model evaluation metrics in Backend/ml/model_metrics.json.

DATASET LABEL MAPPING
- benign, legitimate -> Benign (0)
- phishing, malware, defacement, spam, Exploit, and any other non-benign label -> Malicious (1)

INSTALLATION
1. Extract this upgraded project folder.
2. Open a terminal in the Backend folder.
3. Create/activate your existing Python virtual environment.
4. Install dependencies:
   pip install -r requirements.txt
5. Train the model:
   python train_ml_model.py
   Optional: python train_ml_model.py --epochs 3
6. After successful training, these files are generated:
   Backend/ml/phishing_url_model.joblib
   Backend/ml/model_metrics.json

TEST THE MODEL
Run this command from Backend:
   python -c "from ml_detector import predict_url; print(predict_url('https://example.com/login'))"

IMPORTANT
- Training uses a stratified 80/20 train/test split.
- Character n-gram hashing + SGD logistic classifier is used to handle raw URLs and the large dataset without building a huge TF-IDF vocabulary.
- The confidence value is the model's predicted class probability, not a guarantee.
- The ML module is intentionally separate in this phase. The existing scan API and frontend are not changed yet, so your current project continues to work as before.
- Never treat an ML prediction as a guarantee that a website is safe.
- The actual .env file and credentials are intentionally excluded from this package. Copy your own existing .env into Backend; do not replace it with .env.example unless configuring a fresh environment.


PHASE 2 - ML INTEGRATION
------------------------
The Flask scan endpoint now runs the original rule-based analyzer and then
adds an ML prediction in result.ml_analysis. The original risk_score,
risk_level, indicators, RDAP fields, scan history, and database schema remain
unchanged. The scan response also includes hybrid_verdict.

The trained model must exist at Backend/ml/phishing_url_model.joblib and
metrics at Backend/ml/model_metrics.json. Keep the model files created by
train_ml_model.py when replacing/updating the source project files.

A login-protected GET /api/ml-metrics endpoint returns model evaluation
metrics. The scan result page displays ML prediction, confidence, malicious
probability, and the hybrid verdict.

After updating files, install dependencies from Backend/requirements.txt,
start the Flask backend as usual, sign in, and scan a test URL. If the model
file is absent, the original rule-based scan continues to work and the ML
panel reports that the model is unavailable.
