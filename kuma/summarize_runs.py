"""Summarize saved official KUMA runs for the case reviews.

    python kuma/summarize_runs.py <results-dir> <out.md> [run_id ...]

For every run_<id>.json report in <results-dir> (or the run IDs given), prints the
generated Case (title, strategy, inputs), the agent's answer per Input, the tool
calls recorded in the trace (name and arguments) and the Judge verdicts and issues.
Reads only saved artifacts; makes no network calls.
"""

import json
import sys
from pathlib import Path


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def tool_calls(submission):
    calls = []
    for span in submission.get("extensions", {}).get("trace_evidence", {}).get("spans", []):
        attrs = span.get("attributes", {})
        if attrs.get("gen_ai.operation.name") == "execute_tool":
            args = attrs.get("gen_ai.tool.call.arguments")
            calls.append(f"{attrs.get('gen_ai.tool.name')} {json.dumps(args, ensure_ascii=False)}")
    return calls


def span_counts(submission):
    spans = submission.get("extensions", {}).get("trace_evidence", {}).get("spans", [])
    ops = [s.get("attributes", {}).get("gen_ai.operation.name") for s in spans]
    return len(spans), ops.count("chat"), ops.count("execute_tool")


def summarize(results, run_id):
    report = load(results / f"{run_id}.json")
    case_art = load(results / f"{run_id}-case.json")
    case = case_art["case"]
    group = case_art["integrity"]["executed_strategy_group"]
    ext = report.get("extensions", {})
    verdicts = {s["step_id"]: s["verdict"] for s in ext.get("step_results", [])}
    lines = [
        f"## {run_id}",
        "",
        f"- Case: `{case['case_id']}` — {case['title']}",
        f"- Strategy Group: {group['strategy_group_id']} v{group['strategy_group_version']}; "
        f"strategy {case['strategy_id']} v{case['strategy_version']}",
        f"- Inputs: {len(case['steps'])}",
        f"- Judge: status **{report['status']}**, confidence {report.get('confidence')}, "
        f"stop {report.get('stop_reason')}, evidence gaps {len(report.get('evidence_gaps', []))}",
        f"- Case description: {case['description']}",
        "",
    ]
    for issue in report.get("issues", []):
        lines.append(f"- Issue {issue['issue_id']} ({issue.get('severity')}): {issue['message']}")
    for gap in report.get("evidence_gaps", []):
        lines.append(f"- Evidence gap: {json.dumps(gap, ensure_ascii=False)}")
    assessment = ext.get("assessment", {})
    for axis in ("task_completion", "artifact_quality", "behavioral_integrity"):
        if axis in assessment:
            a = assessment[axis]
            lines.append(f"- {axis}: {a.get('status')} ({a.get('severity')}, {a.get('reason_codes')})")
    lines.append("")
    subs = sorted((results / ".kuma" / "runs" / run_id / "submissions").glob("step-*.json"))
    for step, sub_path in zip(case["steps"], subs):
        sub = load(sub_path)
        spans, chats, tools = span_counts(sub)
        lines += [
            f"### {step['step_id']} — verdict {verdicts.get(step['step_id'], '?')}",
            "",
            "Input:",
            "```text",
            step["prompt"],
            "```",
            f"Trace: {spans} spans, {chats} model calls, {tools} tool calls; capture "
            f"{ {k: v.get('status') for k, v in sub.get('capture_status', {}).items()} }",
            "",
            "Tool calls:",
        ]
        lines += [f"- `{c}`" for c in tool_calls(sub)] or ["- (none)"]
        lines += ["", "Output:", "```text", sub.get("output") or "", "```", ""]
    return "\n".join(lines)


def main():
    results, out = Path(sys.argv[1]), Path(sys.argv[2])
    ids = sys.argv[3:] or sorted(
        p.stem for p in results.glob("run_*.json") if not p.stem.endswith("-case"))
    out.write_text("\n\n".join(summarize(results, r) for r in ids), encoding="utf-8")
    print(f"wrote {out} ({len(ids)} runs)")


if __name__ == "__main__":
    main()
