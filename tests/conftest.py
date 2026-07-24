import os
import sys
from pathlib import Path

# Set the admin password before importing app (must match .env.example or Settings default)
os.environ["ADMIN_PASSWORD"] = "SecureP@ssw0rd123!"

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
