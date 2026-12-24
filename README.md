# CYBER SHIELD AI — Advanced Phishing URL Detection

This upgrade adds a trainable scikit-learn Random Forest model, optional read-oriented VirusTotal and URLhaus lookups, user/admin roles, CSRF protection for browser forms, richer scan records, and administrator analytics.

## What's actually implemented
- **Machine learning:** `train_model.py` trains a RandomForest classifier using URL-only lexical features. It can fetch the UCI PhiUSIIL dataset (ID 967) or consume a compatible CSV. The generated model artifact is created locally after training; no pre-trained weights are bundled.
- **Live reputation:** optional existing-report lookup through VirusTotal and URLhaus. Add API credentials in `.env`. The application does not submit new URLs to VirusTotal for scanning.
- **Analytics:** 14-day scan trend, verdict distribution, top-scanned domains, high-risk domains, total users, total scans, scans today, and flagged scan totals.
- **User experience:** registration, login, personal scan history, scan result explanation, admin-only dashboard.
- **Security baseline:** password hashes, role-protected routes, CSRF protection for form posts, session cookie flags, URL input limits, no server-side navigation to user-supplied URLs.

## 1. Installation (Windows)
1. Extract the ZIP and open the project folder.
2. Double-click `run_windows.bat`. It creates a virtual environment, installs dependencies, copies `.env.example` to `.env` on first run, and opens the new `.env` in Notepad.
3. Change the development secret and administrator password, save the file, and close Notepad.
4. The batch file starts the app. Open `http://127.0.0.1:5000`.

Manual setup:
```powershell
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
# Edit .env and replace SECRET_KEY and BOOTSTRAP_ADMIN_PASSWORD before first start
python app.py
```

## 2. Train the ML model
The first run has no trained model, and the UI explicitly indicates that model training is pending. Open a second Command Prompt in the project folder, activate the same `.venv`, and train from the UCI dataset:
```bash
python train_model.py --fetch-uci
```
This fetches UCI PhiUSIIL via `ucimlrepo`, extracts the raw URL column, builds the same URL-only features used at inference, uses a hostname-grouped hold-out split (stratified by label where feasible), trains a Random Forest, reports accuracy/precision/recall/F1/ROC-AUC/confusion matrix, and writes:
- `models/phishing_url_model.joblib`
- `models/training_metrics.json`

Alternatively, supply a CSV with `URL` and `Label` columns. For the UCI label convention, 0 = phishing and 1 = legitimate:
```bash
python train_model.py --csv path/to/urls.csv
```
Do not use a CSV with a different label convention unless you adapt the mapping in the training script. The split groups by normalised hostname to reduce same-host train/test leakage; it does not guarantee parent-domain or time-separated independence. Evaluate on a time-separated external set before making deployment claims. Dataset overlap, duplicated domains, temporal drift, and class imbalance can inflate benchmark results.

## 3. Configure live reputation
Edit `.env` (do not put keys in source code):
```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
```
Restart Flask after changing environment settings. The model loader can detect a newly-created model artifact on a later scan; restarting the server after training is still recommended.

**Privacy and quotas:** use only URLs that are appropriate to share with each provider. Threat-intelligence services may retain or share queried/submitted indicators. Never query private, confidential, session-bearing, internal, or personally identifying URLs. VirusTotal's public API quota is limited (the provider documents a default rate limit); rate limits and account terms can change. URLhaus community API requires an Auth-Key. The application looks up an existing VirusTotal URL report and does not POST new URLs for scanning.

## 4. Admin access
Bootstrap credentials are read from `.env` (if present) or `config.json` when the database is first initialised. Defaults for a fresh database only:
- username: `admin`
- password: `ChangeMe@123`

Change these before first start. If a database already exists, changing environment values will not reset the existing admin account. Reset the password through a controlled database/admin procedure rather than deleting production data casually.

## 5. Project structure
- `app.py` — Flask app, authentication, scanning route, dashboard analytics.
- `ml_features.py` — deterministic URL feature extraction, heuristic scoring, model inference.
- `train_model.py` — reproducible model training and evaluation.
- `services/reputation.py` — VirusTotal and URLhaus integrations.
- `templates/` — Jinja2 views.
- `static/css/style.css` — cyber UI theme.
- `static/js/app.js` — chart rendering and input helpers.
- `models/` — local trained model and metric report (created after training).
- `data/` — SQLite database (created on first run).
- `PROJECT_REPORT.docx` / `.pdf` — chapter-wise academic documentation.

## 6. Important limitations
- A model trained from a historical public dataset is not automatically reliable on today's URLs. Report actual local test results; do not claim universal accuracy.
- Current ML features are URL lexical/structural only. No webpage HTML, DOM, screenshot, redirects, DNS, WHOIS, or TLS features are fetched.
- A `no match` or missing report from a reputation provider is **not** evidence that a URL is safe.
- This is a prototype. Before public deployment, add production WSGI hosting, HTTPS, a secret manager, rate limiting, account recovery, audit logs, backup/retention controls, privacy notice, dependency scanning, and security review.
- Set `COOKIE_SECURE=1` behind HTTPS. Keep `debug=False`.

## 7. Suggested validation
Test registered-user isolation, admin role enforcement, CSRF rejection, malformed URL handling, very long URLs, reputation provider timeouts, API quota errors, model-missing mode, model-loaded mode, and correct data deletion/retention. Do not click suspicious test URLs; submit URL strings only.

## 8. Expanded academic report
The ZIP includes an expanded 80-page A4 project report in both PDF and editable Word formats:
- `PROJECT_REPORT.pdf` — 80-page PDF submission copy.
- `PROJECT_REPORT.docx` — editable Word report.
- `PROJECT_REPORT_80_PAGES.pdf` / `.docx` — explicitly named copies of the expanded edition.

The report contains extended chapter-wise explanations, requirements and design tables, architecture/DFD/ERD and ML diagrams, security/privacy and STRIDE analysis, performance-test planning, provider handling, a local runbook, and source listings for the main Flask, ML feature, training, and reputation modules. UI figures are clearly labelled as illustrative mockups. Model evaluation metrics must be generated by running the training script locally; no unmeasured accuracy figures are claimed.
