"""OWASP authentication and password storage references."""

AUTH = {"name": "OWASP Authentication Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"}
STORAGE = {"name": "OWASP Password Storage Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"}
GUIDANCE = [
    {"topic": "Password handling", "guidance": "Use TLS, avoid logging secrets, and apply authentication throttling.", "reference": AUTH},
    {"topic": "Password storage", "guidance": "For systems that must verify passwords, use a suitable adaptive password hashing scheme with unique salts; OWASP recommends Argon2id where available.", "reference": STORAGE},
    {"topic": "Application boundary", "guidance": "This assessment application should not store passwords at all.", "reference": STORAGE},
]
