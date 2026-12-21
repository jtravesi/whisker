import requests
import ssl

# ruleid: py-tls-verification-disabled
r = requests.get("https://example.test/api", verify=False)
# ruleid: py-tls-verification-disabled
ctx = ssl._create_unverified_context()
s = requests.Session()
# ruleid: py-tls-verification-disabled
s.verify = False
# ok: py-tls-verification-disabled
r = requests.get("https://example.test/api", timeout=5)
# ok: py-tls-verification-disabled
r = requests.get("https://example.test/api", verify="/etc/ssl/ca.pem")
