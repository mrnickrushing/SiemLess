"""Write the App Store Connect key from APP_STORE_CONNECT_PRIVATE_KEY as a clean PEM file: asc_key.py <path>.

Depending on how the key was stored, Codemagic may hand over the text, a reference to a file, or text whose line
breaks were escaped or lost. Logs say which, and never the key.
"""
import base64
import os
import re
import subprocess
import sys


def load(value, depth=0):
    """(body of the PEM without headers or whitespace, description of the form it came in)"""
    v = value.strip().strip("'\"")
    if depth < 3:
        if v.startswith("@env:"):
            body, how = load(os.environ.get(v[5:], ""), depth + 1)
            return body, "variable reference, " + how
        path = os.path.expanduser(v[6:] if v.startswith("@file:") else v)
        if len(path) < 1024 and "\n" not in path and os.path.isfile(path):
            with open(path) as f:
                body, how = load(f.read(), depth + 1)
            return body, "file, " + how
    how = []
    if "\\n" in v or "\\r" in v:
        v, how = v.replace("\\r", "").replace("\\n", "\n"), ["escaped line breaks"]
    m = re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(.*?)-----END [A-Z ]*PRIVATE KEY-----", v, re.S)
    if not m and depth < 3:
        try:
            inner = base64.b64decode(re.sub(r"\s", "", v), validate=True)
            if b"PRIVATE KEY-----" in inner:
                body, rest = load(inner.decode(), depth + 1)
                return body, "base64 of a PEM, " + rest
        except ValueError:
            pass
    how.append("PEM" if m else "no PEM header")
    if m and "\n" not in v.strip():
        how.append("on one line")
    return re.sub(r"\s", "", m.group(1) if m else v), ", ".join(how)


def pem(value):
    body, how = load(value)
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n" % "\n".join(lines), how


if __name__ == "__main__":
    text, how = pem(os.environ.get("APP_STORE_CONNECT_PRIVATE_KEY", ""))
    print("App Store Connect key: " + how)
    fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    if subprocess.run(["openssl", "pkey", "-in", sys.argv[1], "-noout"], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode:
        os.remove(sys.argv[1])
        raise SystemExit("It is not a usable private key")
