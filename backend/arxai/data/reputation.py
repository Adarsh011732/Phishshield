from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile
from urllib.request import urlopen


def refresh():
    url = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    with urlopen(url, timeout=30) as response:
        lines = response.read(8_000_001)
    if len(lines) > 8_000_000:
        raise ValueError("Feed exceeds size limit")
    hashes = sorted({hashlib.sha256(line.strip().partition(b"#")[0]).hexdigest()
                     for line in lines.splitlines() if line.startswith((b"http://", b"https://"))})
    if not hashes:
        raise ValueError("Empty URL feed")
    target = Path(__file__).resolve().parents[2] / "artifacts/url_reputation.json"
    with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False) as f:
        json.dump({"source": url, "retrieved_utc": datetime.now(timezone.utc).isoformat(), "hashes": hashes}, f)
    Path(f.name).replace(target)
    print(f"Loaded {len(hashes)} exact URL hashes")


if __name__ == "__main__":
    refresh()
