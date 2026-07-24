# Agentic Growth OS Local

This repository contains a lightweight local web app for managing social media growth workflows.

## Run locally

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Copy the environment template and adjust values for your deployment:
   ```bash
   cp .env.example .env
   ```
3. Start the app:
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port 8080
   ```
4. Open http://localhost:8080

Default admin credentials:
- Email: admin@local
- Password: change-me

Production-ready defaults:
- Uses a local SQLite database in the data directory.
- Supports environment-based configuration for app name, admin credentials, autonomy level, and guardrails.
- Includes an admin kill switch for stopping agent actions in a controlled way.
