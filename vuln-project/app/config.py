"""
Configuration module with hardcoded credentials for testing secret-detection rules
(semgrep p/secrets, gitleaks-style patterns, etc).

All values below are FAKE but formatted to match real provider key shapes.
"""

# AWS
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Database
DB_HOST = "prod-db.internal.example.com"
DB_USER = "admin"
DB_PASSWORD = "SuperSecretP@ssw0rd!"
DATABASE_URL = "postgres://admin:SuperSecretP@ssw0rd!@prod-db.internal.example.com:5432/appdb"

# Third-party services
STRIPE_SECRET_KEY = "sk_live_51H8xxxxxxxxxxxxxxxxxxxxxxxxxEXAMPLE00"
SLACK_WEBHOOK_URL = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
SENDGRID_API_KEY = "SG.aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz12"

# JWT signing secret
JWT_SECRET = "myjwtsecret123"

PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
EXAMPLEFAKEKEYDONOTUSEDONOTUSEDONOTUSEDONOTUSEDONOTUSEDONOTUSED
-----END RSA PRIVATE KEY-----"""
