# Test cases for the local rules in semgrep.yml, run with: semgrep --test configs/
# "ruleid" lines must be flagged, "ok" lines must not. Excluded from the SAST scan (.semgrepignore).
import os

# ruleid: hardcoded-credentials
db_password = "SuperSecret123password"

# ruleid: hardcoded-credentials
API_KEY = "abcdef123456"

config = {}
# ruleid: hardcoded-credentials
config["token"] = "tok_live_123456"

# ok: hardcoded-credentials
password = os.environ["DB_PASSWORD"]

# ok: hardcoded-credentials
page_title = "password reset page"

# ok: hardcoded-credentials
token = ""

# ruleid: no-eval
eval(input())
