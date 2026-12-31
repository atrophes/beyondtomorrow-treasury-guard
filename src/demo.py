"""Reproducible adversarial scenario demo and deterministic throughput benchmark."""

from __future__ import annotations

import json
import time

from .policy_engine import TreasuryGuard
from .server import DEMO_SCENARIOS


def run_demo() -> dict[str, object]:
    """Execute all adversarial scenarios plus a 5,000-evaluation latency benchmark."""
    guard = TreasuryGuard()
    base_ts = 1798621200.0
    scenario_results = []

    for idx, (key, spec) in enumerate(DEMO_SCENARIOS.items()):
        res = guard.evaluate(spec["payload"], now=base_ts + idx * 5)
        scenario_results.append(
            {
                "scenario": key,
                "decision": res.decision,
                "risk_score": res.risk_score,
                "codes": [f.code for f in res.findings],
                "ledger_seq": res.ledger_seq,
            }
        )

    # Demonstrate smurfing detection (3rd near-limit transfer inside 1h)
    smurf_outcomes = []
    for i in range(3):
        res = guard.evaluate(
            {
                "tx_id": f"tx-smurf-{i+1}",
                "agent_id": "ap-agent-smurf",
                "vendor_id": "vnd-cloudcompute",
                "vendor_name": "CloudCompute Infrastructure Inc",
                "invoice_no": f"INV-SMURF-{i+1}",
                "amount": "4500.00",
                "currency": "USD",
                "destination_account": "US88CHASE0019283746",
                "jurisdiction": "US",
                "memo": "Split batch payment",
            },
            now=base_ts + 100 + i * 30,
        )
        smurf_outcomes.append({"tx_id": res.tx_id, "decision": res.decision, "codes": [f.code for f in res.findings]})

    # Approve the held IBAN drift transaction as controller
    approval = guard.approve_pending("tx-drift-404", approver_id="cfo-demo", action="APPROVE", now=base_ts + 250)
    chain_check = guard.ledger.verify_chain().to_dict()

    # Pure deterministic evaluation throughput benchmark (5,000 evals)
    bench_guard = TreasuryGuard()
    iterations = 5000
    t0 = time.perf_counter()
    for i in range(iterations):
        bench_guard.evaluate(
            {
                "tx_id": f"bench-{i}",
                "agent_id": f"agent-{i % 50}",
                "vendor_id": "vnd-cloudcompute",
                "vendor_name": "CloudCompute Infrastructure Inc",
                "invoice_no": f"BENCH-{i}",
                "amount": "450.00",
                "currency": "USD",
                "destination_account": "US88CHASE0019283746",
                "jurisdiction": "US",
                "memo": "Automated infra invoice",
            },
            now=base_ts + i,
        )
    elapsed_s = time.perf_counter() - t0

    return {
        "scenarios": scenario_results,
        "smurfing_burst": smurf_outcomes,
        "dual_approval": approval,
        "summary": guard.summary(),
        "chain_verification": chain_check,
        "benchmark": {
            "evaluations": iterations,
            "elapsed_ms": round(elapsed_s * 1000, 2),
            "evals_per_sec": round(iterations / elapsed_s, 1),
            "avg_us_per_eval": round((elapsed_s / iterations) * 1_000_000, 2),
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
