# M3D.3 — Common-Mode Failure Evaluation (`experiments/results/m3d3/common_mode_failures.json`)

Because all four adapters share `CanonicalActionGateway`, a common defect in the gateway would affect every framework simultaneously. All **10/10** common-mode failure probes (including live `stdin` forgery rejection against `python -m aegis.execution.worker.subprocess_worker`) were detected/blocked, confirming that `24/24` cross-framework agreement is backed by independent negative controls rather than shared silent failure.
