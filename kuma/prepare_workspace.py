"""Copy the built Agent and its assets into the folders the KUMA runner uses.

Mirrors what the Dockerfile does for the container image:
  kuma/my-agent.jar            <- target/triagedesk.jar   (for docker build)
  kuma/samples/                <- samples/*                (for docker build)
  kuma/workspace/my-agent.jar  <- target/triagedesk.jar   (for run_host.py)
  kuma/workspace/requirement.md, kuma/workspace/samples/

Run from the repository root after `mvn package`:
    python kuma/prepare_workspace.py
"""

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KUMA = ROOT / "kuma"
JAR = ROOT / "target" / "triagedesk.jar"
SAMPLES = ("alerts.json", "auth.log", "access.log")


def copy_assets(dest):
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(JAR, dest / "my-agent.jar")
    (dest / "samples").mkdir(exist_ok=True)
    for name in SAMPLES:
        shutil.copy2(ROOT / "samples" / name, dest / "samples" / name)


def main():
    if not JAR.is_file():
        raise SystemExit(f"{JAR} not found: run `mvn package` first")
    copy_assets(KUMA)
    workspace = KUMA / "workspace"
    copy_assets(workspace)
    shutil.copy2(KUMA / "requirement.md", workspace / "requirement.md")
    print("Prepared", KUMA / "my-agent.jar", "and", workspace)


if __name__ == "__main__":
    main()
