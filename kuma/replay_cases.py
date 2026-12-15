"""Replay the Inputs of saved official KUMA Cases against a local build of the Agent.

This does not call KUMA (no credit, no Judge): it reads results/run_<id>-case.json,
sends that Case's Inputs in order to one `java -jar <workspace>/my-agent.jar
--eval-session` (the same JSON-lines protocol), and saves the answers and the
tool trace, so the student can compare them with the Judge's findings for the
baseline Agent before spending credit on hosted retest Cases.

Usage (from kuma/, model settings in the environment):
    python replay_cases.py <label> <workspace-dir> <run_id> [<run_id> ...] [--runs N]
Writes results/replay/<label>.json.
"""

import json
import sys
import time
from pathlib import Path

import local_checks

HERE = Path(__file__).resolve().parent


def main():
    args = sys.argv[1:]
    runs = 1
    if "--runs" in args:
        i = args.index("--runs")
        runs = int(args[i + 1])
        del args[i:i + 2]
    label, workspace, run_ids = args[0], Path(args[1]).resolve(), args[2:]
    local_checks.WORKSPACE = workspace
    out_dir = HERE / "results" / "replay"
    out_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for run_id in run_ids:
        case = json.loads((HERE / "results" / f"{run_id}-case.json").read_text(encoding="utf-8"))["case"]
        inputs = [step["prompt"] for step in case["steps"]]
        for attempt in range(1, runs + 1):
            started = time.time()
            try:
                answers = local_checks.ask_all(inputs, timeout=180)
            except Exception as error:  # record the failure and continue with the next Case
                answers = [f"ERROR: {error}"]
            trace = [l for l in getattr(local_checks.ask_all, "last_stderr", "").splitlines()
                     if l.startswith("tool: ")]
            records.append({"run_id": run_id, "case_id": case["case_id"], "title": case["title"],
                            "attempt": attempt, "inputs": inputs, "answers": answers,
                            "tool_trace": trace, "seconds": round(time.time() - started, 1)})
            print(f"{run_id} attempt {attempt}: {len(answers)} answers, {len(trace)} tool calls", flush=True)
    path = out_dir / f"{label}.json"
    path.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved {path.relative_to(HERE)}")


if __name__ == "__main__":
    main()
