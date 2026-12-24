"""Environment-backed configuration. Secrets are read only when needed."""

import os

APP_NAME = "SecurePass Intelligence"
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
HIBP_TIMEOUT_SECONDS = 5.0
MAX_PASSWORD_LENGTH = 1024
MAX_CSV_BYTES = 5_000_000
AI_BASE_URL = os.getenv("SECUREPASS_AI_BASE_URL", "https://api.openai.com/v1")
AI_MODEL = os.getenv("SECUREPASS_AI_MODEL", "gpt-4o-mini")
AI_API_KEY_ENV = "OPENAI_API_KEY"
