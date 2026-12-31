# TreasuryGuard — Deterministic Policy Firewall for Enterprise AI Finance Agents

**Zero-dependency Python 3.11+ deterministic pre-execution firewall and tamper-evident SHA-256 audit ledger** built for Enterprise & Fintech AI agents handling corporate payables, vendor invoices, and treasury transfers.

## Why TreasuryGuard?

Autonomous finance agents ingest untrusted invoices, vendor emails, and ERP memos before invoking payment APIs. Relying solely on an LLM prompt to enforce spend policies fails against:
- **Indirect prompt injection & invisible Unicode smuggling** (`\u200b` / `\u202e` bidi overrides or base64-encoded payout overrides)
- **Structuring / smurfing bursts** (splitting a $13,500 transfer into three $4,500 payouts under a $5,000 single-tx ceiling)
- **Duplicate invoice replay** (e.g., `INV-8841` vs `inv-8841` with `1200.000`)
- **Vendor lookalike typosquatting** (`Cl0udCompute Infrastructure Inc` vs `CloudCompute Infrastructure Inc`)
- **Silent IBAN / wallet destination drift** on legitimate vendors

TreasuryGuard sits **in front of the payment execution tool** as a pure deterministic policy engine + dual-control approval queue + cryptographic hash-chained audit ledger.

## Features

1. **23 Deterministic Guardrail Rules (`src/policy_engine.py`, `GET /api/rules`):**
   - `Decimal` exact FX normalization (`USD`, `USDC`, `USDT`, `EUR`, `GBP`, `CAD`, `SGD`)
   - Empty `destination_account` blocker (`TG-DST-001`) + `1 MiB` (`413`) HTTP body-size guard + chunked framing rejection (`400`) + `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY`
   - Homoglyph-resistant invisible Unicode / bidi / base64 (incl. padded, unpadded & URL-safe) / multi-pass BFS URL-percent, HTML-entity, & `\xXX`/`\uXXXX` escape-sequence prompt-injection scanner (`TG-INJ-001..003`, folds Cyrillic/Greek confusables across untrusted invoices, vendor names, invoice IDs, destinations, `tx_id`, `agent_id`, and decoded base64, catching mixed `&#x25;` + `%20`, `\u0064isregard`, and `\x62ypass` chains)
   - Canonical SHA-256 duplicate-invoice replay (normalizes `vendor_id` punctuation/homoglyphs, `invoice_no`, and beneficiary `destination_account` to block amount/currency/alias/lookalike replay variants) & NFKC/invisible-normalized non-inflating duplicate `tx_id` idempotency blockers (`TG-DUP-001`, `TG-TX-001`), plus full `--ledger` restart state & auto-sequence hydration
   - Invoice-text vs payout-amount reconciliation blocker (`TG-REC-001`, NFKC/invisible/homoglyph-folded and anchored on explicit payable totals such as `Total due`, `Total (USD):`, `Total amount due`, `Invoice total`, `Amount payable`, `Grand total`, and standalone `Total:` ignoring `Subtotal:`/`Tax:`/`Discount:` decoys, including currency-qualified `$` amounts like `CAD $1,250.00`, `$1,250.00 CAD`, `C$1,250.00`, `CA$1,250.00`, `SG$1,250.00`, and bare anchored totals like `Total due: 1,200.00`)
   - Cross-script uppercase/lowercase Unicode homoglyph (Cyrillic `Ѕ/Ј/Һ/Ԝ/...`, Greek `Ι/Ν/Υ/Η/Ϲ/...`, leetspeak) + corporate legal-suffix stem stripping + Levenshtein vendor typosquat detector (`TG-LOOK-001`, catching `vendor_name`, legal-suffix swaps like `Corp`/`Inc`/`LLC`, and `vendor_id` spoofs even when `vendor_name` is benign) & registered legal-name mismatch blocker (`TG-VND-002`)
   - ASCII decimal amount validation (`TG-AMT-001`) + collision-safe auto-generated `tx_id` sequence when omitted
   - Whitespace- and hyphen-normalized beneficiary payout-account drift & registered-vendor jurisdiction mismatch detection triggering `REQUIRE_DUAL_APPROVAL` (`TG-DRIFT-001`, `TG-JUR-001`), homoglyph-resistant Maker-Checker Segregation of Duties (`TG-SOD-001`), & `rejected_usd_total` telemetry
   - Rolling `1h` and `24h` **canonical** `agent_id` (defeating case/Cyrillic/invisible-char rotation) and **canonical `vendor_id` + normalized `destination_account`** velocity caps & structuring detector including in-flight pending dual-approval holds (`TG-VEL-001..003`, `TG-SMURF-001`), protected by `threading.RLock` across concurrent HTTP bursts
   - Sanctions / high-risk jurisdiction, multi-correspondent IBAN country-prefix, & labeled SWIFT/BIC (`SWIFT CODE:`, `SWIFT/BIC:`) enforcement across `destination_account`, `memo`, and `invoice_text` (`TG-SAN-001`, catches mixed `DE89... / SWIFT CODE: BKKPKPPY`, correspondent `IR`/`SY`/`CU`/`KP` routing inside invoice memos, and Cyrillic/Greek lookalikes)
   - Side-effect-free policy dry-run simulation (`TreasuryGuard.simulate()` without mutating `_spend_history`, `POST /api/simulate`, MCP `simulate_vendor_payout`) and atomic ERP batch evaluation (`POST /api/evaluate/batch`, up to 100 items) plus live `GET /api/policy` thresholds/currencies snapshot
2. **MCP JSON-RPC 2.0 Tool Firewall (`src/mcp_firewall.py`):**
   - Exposes `propose_vendor_payout`, `simulate_vendor_payout`, `list_pending_approvals`, `resolve_dual_approval` (enforcing `TG-SOD-001`), `verify_audit_chain`, and `get_audit_summary` over **both** HTTP `POST /mcp` and CLI stdio (`python3 -m src.mcp_firewall`), with strict JSON-RPC `-32602` parameter validation.
3. **Tamper-Evident SHA-256 Hash Chain (`src/hash_chain.py`):**
   - Every evaluation and CFO/Controller sign-off binds `seq`, `prev_hash`, `timestamp`, and canonical JSON payload into an append-only SHA-256 chain.
   - `verify_chain()` immediately detects any post-hoc log tampering or sequence modification; exportable via `GET /api/export/ledger.jsonl`, formula-safe `GET /api/export/ledger.csv`, `GET /api/tx/<tx_id>` per-transaction proof lookup, and `GET /api/export/report.md`.
4. **Zero-Dependency Local Studio (`src/server.py`):**
   - XSS-escaped web console (`http://127.0.0.1:8787`) with 8 one-click adversarial scenarios, **Dry-Run Simulation** mode (`POST /api/simulate`), **4-Tx Batch** evaluation (`POST /api/evaluate/batch`), Policy Thresholds & Sanctions Corridor drawer (`GET /api/policy`), Approved Vendor Registry drawer, collapsible 23-rule policy catalog (`GET /api/rules`), live KPI strip (including controller-rejected USD telemetry), dual-approval queue with configurable `Approver ID` (demonstrating live `HTTP 409` Maker-Checker SoD enforcement), decision-filtered & bounded JSONL ledger (`GET /api/ledger?decision=...&limit=1..1000`), `HEAD` health/metrics probes, formula-safe CSV export (`GET /api/export/ledger.csv`), & Markdown compliance report (`GET /api/export/report.md` with flagged evaluation table), Prometheus `/metrics`, `GET /api/vendors`, and instant cryptographic chain verification (`assets/desktop-studio.png`, `assets/mobile-studio.png`).

## Quickstart

```bash
# 1. Run automated test suite (31/31 unit, persistence hydration, dry-run & batch API, MCP, HEAD/413/chunked/type bounds, CSV/tx proof, SoD, concurrency & live HTTP integration tests)
pytest -q

# 2. Run reproducible adversarial demo + 5,000-evaluation benchmark
# Verified on Apple M2 Pro (Python 3.11): 2,098.8 evals/sec (476.47 us/eval), 12-entry SHA-256 chain valid
python3 -m src.demo

# 3. Launch local interactive studio (+ POST /mcp + GET /metrics)
python3 -m src.server --port 8787

# 4. Or run as stdio MCP tool firewall
python3 -m src.mcp_firewall
```

## License

MIT (`LICENSE`)
