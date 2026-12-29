#!/usr/bin/env python3
"""Personal data must not get into a public repository. Looks at every file git knows, and with --history at everything that has ever been
committed: private keys, tokens, server links and subscriptions that are not examples, home folders, mail addresses.
   python3 scripts/clean.py [--history]"""
import re, subprocess, sys
sys.stdout.reconfigure(encoding="utf-8")
# hosts that belong to nobody: RFC 2606, the machine itself, documentation networks, placeholders of tests
EXAMPLE = re.compile(r"""(?ix)(^|\.)(example(\.(com|org|net))?|test|invalid|local|localhost)$ | ^(127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.2\.3\.4|9\.9\.9\.9)
    | [%${}<>*…] | ^(host|h|server|address|s|a|b|x|name|ip)$ """)
RULES = {
    "a private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/]{40}"),
    "a token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[\w-]{20,}|sk-[A-Za-z0-9_-]{32,}|xox[abp]-[\w-]{20,}|AKIA[0-9A-Z]{16})\b"),
    "a home folder": re.compile(r"(?i)[a-z]:[\\/]+users[\\/]+(?!(?:\w|me|user|users?name|name|runneradmin|public|default|test|имя)\b)[\w.-]+[\\/]|/home/(?!(?:\w|me|user|runner|name|build)\b)[\w.-]+/"),
    "a mail address": re.compile(r"(?i)\b[\w.+-]+@(?:gmail|yandex|mail|proton(?:mail)?|outlook|hotmail|icloud|bk|list|inbox)\.(?:com|ru|me|net)\b"),
}
LINK = re.compile(r"\b(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|anytls|wireguard)://[^\s\"'`<>\\)]+", re.I)
SUB = re.compile(r"https?://([^/\s\"'`<>]+)/(?:api/)?sub(?:scription)?/([A-Za-z0-9_-]{16,})")
def host(link):
    body = link.split("://", 1)[1].split("#")[0].split("?")[0]
    if "@" not in body: return ""  # the address is inside of base64: a server of a test
    h = body.rsplit("@", 1)[1].split("/")[0]
    return h[1:h.index("]")] if h.startswith("[") and "]" in h else h.rsplit(":", 1)[0]
def look(text):
    for kind, r in RULES.items():
        for m in r.finditer(text): yield kind, m.start()
    for m in LINK.finditer(text):
        h = host(m.group(0))
        if h and not EXAMPLE.search(h) and "." in h: yield "a link of a real server", m.start()
    for m in SUB.finditer(text):
        if not EXAMPLE.search(m.group(1).split(":")[0]): yield "a subscription", m.start()
def git(*a): return subprocess.run(["git", "-c", "core.quotepath=off", *a], capture_output=True, check=True).stdout
def files():
    for f in filter(None, git("ls-files", "-z").decode("utf-8").split("\0")):
        try: yield f, open(f, "rb").read()
        except (IsADirectoryError, FileNotFoundError): pass
def history():
    for l in git("rev-list", "--objects", "--all").decode("utf-8", "replace").splitlines():
        h, _, name = l.partition(" ")
        if name and git("cat-file", "-t", h).strip() == b"blob": yield f"{name} ({h[:9]})", git("cat-file", "blob", h)
bad = n = 0
for name, b in history() if "--history" in sys.argv else files():
    n += 1
    if b"\0" in b[:8000] or "LICENSE" in name.upper(): continue  # authors of libraries sign with their mail
    t = b.decode("utf-8", "replace")
    for kind, at in look(t):
        bad += 1
        print(f"{name}:{t.count(chr(10), 0, at) + 1}: {kind}")  # what exactly is not printed: the log is public too
print(f"{n} files, found: {bad}")
sys.exit(1 if bad else 0)
