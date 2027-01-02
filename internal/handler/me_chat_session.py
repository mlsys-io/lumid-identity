# Runs in the person's own chat sandbox (me_chat_session.go), as `python3 -I -`.
#   look <session> <app>            packs the conversation and the memory; says what is there
#   part <session> <sha256> <at>    one piece of that pack
import base64, glob, hashlib, io, json, os, re, sys, tarfile

LINE, PIECE = "LUMID-CHAT ", 72000


def say(**v):
    print(LINE + json.dumps(v))
    sys.exit(0)


what, session = sys.argv[1:3]
place = f"/tmp/lumid-chat-{session}-"
if what == "part":
    sha, at = sys.argv[3], int(sys.argv[4])
    try:
        with open(f"{place}{sha}.tgz", "rb") as f:
            f.seek(at)
            data = f.read(PIECE)
            say(data=base64.b64encode(data).decode(), next=at + len(data) if f.read(1) else 0)
    except FileNotFoundError:
        say(stale=True)

app = sys.argv[3]
for p in glob.glob("/proc/[0-9]*/cmdline"):
    try:
        args = open(p, "rb").read().split(b"\0")
    except OSError:
        continue
    if any(a in (b"--resume", b"--session-id") and b == session.encode() for a, b in zip(args, args[1:])):
        say(busy=True)
found = [f for f in glob.glob(os.path.expanduser(f"~/.claude/projects/*/{session}.jsonl")) if not os.path.islink(f)]
if not found:
    say(gone=True)
talk = max(found, key=os.path.getmtime)
with open(talk, "rb") as f:
    rows = f.read()
rows = rows[: rows.rfind(b"\n") + 1]
notes, folder = {}, os.path.join(os.path.dirname(talk), "memory")
for name in sorted(os.listdir(folder))[:300] if os.path.isdir(folder) else []:
    path = os.path.join(folder, name)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,120}\.md", name) and os.path.isfile(path) and not os.path.islink(path) and os.path.getsize(path) < 256 << 10:
        notes[name] = open(path, encoding="utf-8", errors="replace").read()
pack = io.BytesIO()
with tarfile.open(fileobj=pack, mode="w:gz", compresslevel=6) as tar:
    for name, data in (("conversation.jsonl", rows), ("memory.json", json.dumps(notes).encode())):
        info = tarfile.TarInfo(name)
        info.size, info.mode = len(data), 0o600
        tar.addfile(info, io.BytesIO(data))
pack = pack.getvalue()
if len(pack) > 10_000_000:
    say(big=True)
sha = hashlib.sha256(pack).hexdigest()
for old in glob.glob(place + "*"):
    os.remove(old)
with open(f"{place}{sha}.part", "wb") as f:
    f.write(pack)
os.rename(f"{place}{sha}.part", f"{place}{sha}.tgz")
here = os.getcwd()
loose = sorted(n for n in os.listdir(here) if not n.startswith(".") and n != app and not os.path.exists(os.path.join(here, n, ".git")))
say(size=len(rows), packed=len(pack), sha256=sha, workspace=here, loose=loose[:5], loose_more=max(0, len(loose) - 5))
