# MedVault
A GDPR-Compliant Hospital Records System Built on the CIA Triad

CS-3002 Information Security, Assignment 4 - Muntaha Adnan (23K-0531), BCS-7D

## Run
    pip install -r requirements.txt
    streamlit run dashboard.py       # opens http://localhost:8501  (run from inside this folder)
    python check_vault.py            # 48 automated checks on a temporary database

Demo sign-ins: `admin / admin123`, `Dr. Muntaha / doc123`, `Roha_recep / rec123`

## Layout
- `dashboard.py` Streamlit interface (tabs per role, blue theme in `.streamlit/config.toml`)
- `medvault/` the application: `settings`, `crypto`, `validators`, `store`, `audit`, `access`, `services`, `seed`
- `vault.db` SQLite database (11 fictional patients, 3 awaiting anonymization)
- `vault.key` Fernet key (demo only; use the `MEDVAULT_KEY` environment variable in production)
- `Assignment4.ipynb` step-by-step walkthrough with saved outputs
