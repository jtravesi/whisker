import hashlib

# ruleid: py-weak-hash
digest = hashlib.md5(password.encode()).hexdigest()
# ruleid: py-weak-hash
h = hashlib.new("sha1", data)
# ok: py-weak-hash
etag = hashlib.md5(body, usedforsecurity=False).hexdigest()
# ok: py-weak-hash
h = hashlib.sha256(data).hexdigest()
