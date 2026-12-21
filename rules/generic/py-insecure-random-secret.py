import random
import secrets
import string

# ruleid: py-insecure-random-secret
reset_token = "".join(random.choice(string.ascii_letters) for _ in range(32))
# ruleid: py-insecure-random-secret
otp = random.randint(100000, 999999)
# ok: py-insecure-random-secret
reset_token = secrets.token_urlsafe(32)
# ok: py-insecure-random-secret
delay = random.uniform(0.5, 1.5)
