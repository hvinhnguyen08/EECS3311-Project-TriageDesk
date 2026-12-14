### 4.2 Strategy Group and official Cases

**Status: the ten official KUMA Cases have not been run yet.** The official generation and Judge need a KUMA API key from defuzex.ai (course account, key with SDK access, Generate cases and Run evaluations). At the time of writing no key was available to this project. Everything up to that step is ready and verified:
- the evaluation entry point;
- the Agent Profile;
- the runner (`kuma/run_host.py evaluate` / the Docker command in Section 1.3);
- a real-model preflight that passes with complete model and tool evidence.

The official runs will be added here (Strategy Group and version from `kuma strategies list`, ten numbered Case reviews with run IDs, input counts, Judge status and my own judgement), with their evidence in `kuma/results/`.
