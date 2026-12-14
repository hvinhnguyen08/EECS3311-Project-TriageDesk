"""Run the course's evaluate.py or preflight.py on the host instead of in Docker.

The provided runner files are kept unchanged. They hard-code the container paths
/workspace (the Agent's JAR, requirement.md and sample data) and /results (saved
Cases and reports). This launcher maps those two paths to host folders and then
calls the unchanged main() of the chosen script, so the protocol, KUMA calls and
evidence handling are exactly the ones in the course template.

Usage (from the kuma/ folder, with the KUMA venv active):
    python run_host.py preflight
    python run_host.py evaluate

Environment:
    KUMA_WORKSPACE  host folder used as /workspace (default: ./workspace)
    KUMA_RESULTS    host folder used as /results   (default: ./results)
KUMA itself refuses to run outside Docker unless create_run(allow_local=True)
is passed; this launcher passes it, so KUMA records the Run's scope as "local".

Credentials (KUMA_API_KEY, LLM_API_KEY, ...) are read from the environment only.
"""

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKSPACE = Path(os.environ.get("KUMA_WORKSPACE", HERE / "workspace")).resolve()
RESULTS = Path(os.environ.get("KUMA_RESULTS", HERE / "results")).resolve()


def host_path(value):
    """Map a container path string to the matching host path string."""
    if isinstance(value, (str, os.PathLike)):
        text = os.fspath(value)
        if text == "/workspace" or text.startswith("/workspace/"):
            return str(WORKSPACE) + text[len("/workspace"):]
        if text == "/results" or text.startswith("/results/"):
            return str(RESULTS) + text[len("/results"):]
    return value


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"evaluate", "preflight"}:
        sys.exit("usage: python run_host.py evaluate|preflight")
    if not (WORKSPACE / "my-agent.jar").is_file():
        sys.exit(f"missing {WORKSPACE / 'my-agent.jar'}: run prepare_workspace first")
    RESULTS.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(HERE))

    import java_session

    real_popen = subprocess.Popen

    class HostPopen(real_popen):
        def __init__(self, args, *rest, **kwargs):
            args = [host_path(a) for a in args]
            if "cwd" in kwargs:
                kwargs["cwd"] = host_path(kwargs["cwd"])
            super().__init__(args, *rest, **kwargs)

    java_session.subprocess.Popen = HostPopen

    module = __import__(sys.argv[1])
    real_path = module.Path
    module.Path = lambda value, *more: real_path(host_path(value), *more)
    real_create_run = module.create_run

    def create_run(**kwargs):
        for key in ("repo_path", "storage_path", "agent_profile_path"):
            if key in kwargs:
                kwargs[key] = host_path(kwargs[key])
        # No Docker on this machine: KUMA's explicit local mode. The Run is
        # recorded with scope "local" instead of "container" (see README).
        kwargs.setdefault("allow_local", True)
        return real_create_run(**kwargs)

    module.create_run = create_run
    module.main()


if __name__ == "__main__":
    main()
