# Agentic Growth OS Local

This repository contains a lightweight local web app for managing social media growth workflows.

## Run locally

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Start the app:
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port 8080
   ```
3. Open http://localhost:8080

Default admin credentials:
- Email: admin@local
- Password: change-me

The app uses a local SQLite database in the data directory and stores credentials locally in the app database.
