"""Exercise both final native binaries without opening a desktop window."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def run(binary, *args):
    return json.loads(subprocess.check_output([binary, *args], timeout=30))


release = Path(sys.argv[1]).resolve()
suffix = ".exe" if os.name == "nt" else ""
with TemporaryDirectory(prefix="sentinel test ") as tmp:
    path = Path(tmp) / "package.json"
    data = b'{"scripts":{"install":"echo example"}}'
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    result = run(release / ("sentinel" + suffix), "scan", path, "--json")
    assert (result["score"], result["sha256"], result["partial"]) == (18, digest, False)
    for name in ("sentinel", "sentinel-app"):
        binary = release / (name + suffix)
        report = run(binary, "--sentinel-static-reader-v1", path)["Ok"]
        assert (report["score"], report["sha256"]) == (18, digest)
        assert "Err" in run(binary, "--sentinel-static-reader-v1", path.with_name("missing"))
