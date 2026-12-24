"""container_peak.py DIR: puts the peak memory a container read of itself
(DIR/memory.peak, bytes) in DIR/step.measure.json, or none when it was stopped
before it wrote it. The peak measured outside is the docker command's own."""
import json
import sys
from pathlib import Path


def fix(folder):
    path = Path(folder) / "step.measure.json"
    measure = json.loads(path.read_text(encoding="utf-8"))
    try:
        measure["peak_mb"] = round(int((Path(folder) / "memory.peak").read_text().strip()) / 1048576, 1)
    except (OSError, ValueError):
        measure["peak_mb"] = None
    measure["cpu_seconds"] = None
    path.write_text(json.dumps(measure) + "\n", encoding="utf-8")


if __name__ == "__main__":
    fix(sys.argv[1])
