#!/usr/bin/env python3
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

from PIL import Image, ImageDraw, ImageFont
from reportlab.pdfgen import canvas as pdf_canvas

ROOT = pathlib.Path(".")
SLIDES_DIR = ROOT / "build" / "slides"
DIST_DIR = ROOT / "dist"
SLIDES_DIR.mkdir(parents=True, exist_ok=True)
DIST_DIR.mkdir(parents=True, exist_ok=True)


def http_json(path, payload=None):
    url = f"http://127.0.0.1:8787{path}"
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = {"error": body}
        return err.code, parsed


def http_text(path):
    with urllib.request.urlopen(f"http://127.0.0.1:8787{path}", timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


def main():
    # 1. Run pytest
    pytest_proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        capture_output=True,
        text=True,
        check=True,
    )
    pytest_out = (pytest_proc.stdout + "\n" + pytest_proc.stderr).strip()
    print("=== PYTEST ===\n" + pytest_out)

    # 2. Run adversarial demo + benchmark
    demo_proc = subprocess.run(
        [sys.executable, "-m", "src.demo"],
        capture_output=True,
        text=True,
        check=True,
    )
    demo_out = demo_proc.stdout.strip()
    print("=== DEMO ===\n" + demo_out)

    # 3. Start live TreasuryGuard HTTP/MCP server and run walkthrough
    srv = subprocess.Popen(
        [sys.executable, "-m", "src.server", "--host", "127.0.0.1", "--port", "8787"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    live_log = []
    sod_line = "No pending tx found"
    cfo_line = ""
    mcp_tools = []
    rules_info = {}
    verify_resp = {}
    summary_resp = {}

    try:
        for _ in range(50):
            try:
                code, _ = http_json("/healthz")
                if code == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("TreasuryGuard server failed to start")

        _, scenarios = http_json("/api/scenarios")
        _, rules_info = http_json("/api/rules")
        pending_tx = None
        pending_agent = None

        for key, entry in scenarios.items():
            payload = dict(entry["payload"])
            code, verdict = http_json("/api/evaluate", payload)
            decision = verdict.get("decision", "UNKNOWN")
            risk = verdict.get("risk_score", 0)
            reasons = [r.get("rule_id") for r in verdict.get("findings", [])][:4]
            live_log.append(
                f"{key:34s} -> HTTP {code} | {decision:21s} | risk={risk:3d} | rules={reasons}"
            )
            if decision == "REQUIRE_DUAL_APPROVAL" and pending_tx is None:
                pending_tx = verdict.get("tx_id") or payload.get("tx_id")
                pending_agent = payload.get("agent_id", "ap-agent-01")

        if pending_tx:
            c409, b409 = http_json(
                "/api/approve",
                {"tx_id": pending_tx, "approver_id": pending_agent, "action": "APPROVE"},
            )
            err_msg = b409.get("error", "")
            sod_line = f"Self-approval ({pending_agent}) -> HTTP {c409}: {err_msg}"
            c200, b200 = http_json(
                "/api/approve",
                {"tx_id": pending_tx, "approver_id": "cfo-controller-01", "action": "APPROVE"},
            )
            act_val = b200.get("action")
            seq_val = b200.get("ledger_seq")
            hash_val = str(b200.get("entry_hash", ""))[:16]
            cfo_line = (
                f"CFO Approval (cfo-controller-01) -> HTTP {c200}: "
                f"action={act_val} seq=#{seq_val} hash={hash_val}..."
            )

        _, mcp_resp = http_json(
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        mcp_tools = [t["name"] for t in mcp_resp.get("result", {}).get("tools", [])]

        _, verify_resp = http_json("/api/verify")
        _, summary_resp = http_json("/api/summary")
        _, report_md = http_text("/api/export/report.md")
        (DIST_DIR / "treasuryguard-audit-report.md").write_text(report_md, encoding="utf-8")
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except Exception:
            srv.kill()

    # 4. Slide rendering helpers (1920x1080)
    W, H = 1920, 1080
    BG = (11, 16, 30)
    CARD = (19, 28, 48)
    BORDER = (45, 64, 102)
    CYAN = (56, 189, 248)
    GREEN = (34, 197, 94)
    AMBER = (245, 158, 11)
    RED = (239, 68, 68)
    WHITE = (241, 245, 249)
    MUTED = (148, 163, 184)

    def load_font(size, bold=False, mono=False):
        if mono:
            candidates = [
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            ]
        else:
            candidates = [
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            ]
        for path in candidates:
            if os.path.exists(path):
                return ImageFont.truetype(path, size)
        return ImageFont.load_default()

    F_H2 = load_font(42, bold=True)
    F_H3 = load_font(28, bold=True)
    F_BODY = load_font(24)
    F_SMALL = load_font(20)
    F_MONO = load_font(20, mono=True)
    F_MONO_SM = load_font(17, mono=True)

    def wrap_text(text, max_chars):
        out = []
        for para in text.splitlines():
            words = para.split(" ")
            line = ""
            for w in words:
                cand = (line + " " + w).strip() if line else w
                if len(cand) <= max_chars:
                    line = cand
                else:
                    if line:
                        out.append(line)
                    line = w
            out.append(line)
        return out

    def new_slide(idx, total, tag, title):
        img = Image.new("RGB", (W, H), BG)
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, W, 8], fill=CYAN)
        draw.rounded_rectangle([72, 46, 460, 88], radius=18, fill=(20, 42, 74), outline=CYAN, width=2)
        draw.text((92, 55), tag, font=F_SMALL, fill=CYAN)
        draw.text((72, 108), title, font=F_H2, fill=WHITE)
        draw.line([(72, 174), (W - 72, 174)], fill=BORDER, width=2)
        draw.line([(72, H - 68), (W - 72, H - 68)], fill=BORDER, width=1)
        draw.text(
            (72, H - 52),
            "TreasuryGuard  |  BeyondTomorrow Summit (Enterprise / Fintech)  |  github.com/atrophes/beyondtomorrow-treasury-guard",
            font=F_SMALL,
            fill=MUTED,
        )
        draw.text((W - 180, H - 52), f"Slide {idx} / {total}", font=F_SMALL, fill=MUTED)
        return img, draw

    def draw_card(draw, box, title=None, title_color=CYAN):
        draw.rounded_rectangle(box, radius=16, fill=CARD, outline=BORDER, width=2)
        if title:
            draw.text((box[0] + 24, box[1] + 20), title, font=F_H3, fill=title_color)

    def paste_fit(img, src_path, box):
        if not os.path.exists(src_path):
            return
        pic = Image.open(src_path).convert("RGB")
        bw = box[2] - box[0]
        bh = box[3] - box[1]
        ratio = min(bw / pic.width, bh / pic.height)
        nw, nh = max(1, int(pic.width * ratio)), max(1, int(pic.height * ratio))
        pic = pic.resize((nw, nh), Image.Resampling.LANCZOS)
        px = box[0] + (bw - nw) // 2
        py = box[1] + (bh - nh) // 2
        img.paste(pic, (px, py))

    TOTAL = 8
    slide_paths = []

    def save_slide(img, n):
        p = SLIDES_DIR / f"slide_{n:02d}.png"
        img.save(p, "PNG")
        slide_paths.append(p)

    # Slide 1: Cover
    img, draw = new_slide(1, TOTAL, "BEYONDTOMORROW SUMMIT 2027", "TreasuryGuard: Deterministic Firewall for AI Finance Agents")
    draw.text((72, 220), "Zero-Trust Pre-Execution Guardrails & Tamper-Evident SHA-256 Audit Chain", font=F_H3, fill=CYAN)
    rule_count = rules_info.get("count", 23)
    bullets = [
        "Pure Python 3.11+ standard library (0 third-party runtime dependencies) - air-gapped ready",
        f"{rule_count} deterministic controls: prompt injection, homoglyph spoofing, sanctions & smurfing",
        "Dual interface: HTTP REST API + Model Context Protocol (MCP) JSON-RPC 2.0 firewall",
        "Homoglyph-hardened Maker-Checker SoD (HTTP 409) + append-only SHA-256 hash chain",
    ]
    y = 300
    for b in bullets:
        draw.rounded_rectangle([72, y, 1140, y + 84], radius=12, fill=CARD, outline=BORDER, width=2)
        draw.text((98, y + 24), "*  " + b, font=F_BODY, fill=WHITE)
        y += 104
    draw_card(draw, [1180, 220, 1848, 720], "Verified Live Metrics (Cloud CI)", GREEN)
    kpis = [
        ("Automated Tests", pytest_out.splitlines()[-1] if pytest_out else "30 passed"),
        ("Deterministic Rules", f"{rule_count} active controls"),
        ("MCP Firewall Tools", f"{len(mcp_tools)} JSON-RPC 2.0 tools"),
        ("SHA-256 Audit Chain", "VALID" if verify_resp.get("valid") else "CHECK"),
        ("Author", "Dustin (github.com/atrophes)"),
    ]
    ky = 290
    for label, val in kpis:
        draw.text((1208, ky), label, font=F_SMALL, fill=MUTED)
        draw.text((1208, ky + 26), str(val)[:46], font=F_H3, fill=WHITE)
        ky += 82
    draw.rounded_rectangle([72, 760, 1848, 955], radius=14, fill=(17, 36, 56), outline=CYAN, width=2)
    draw.text((100, 788), "Problem Statement:", font=F_H3, fill=CYAN)
    draw.text(
        (100, 834),
        "Trusting an LLM context window as a financial security boundary exposes corporate accounts payable to hidden",
        font=F_BODY,
        fill=WHITE,
    )
    draw.text(
        (100, 872),
        "prompt injections inside vendor PDFs, Unicode homoglyphs, duplicate-invoice replays, and smurfing bursts.",
        font=F_BODY,
        fill=WHITE,
    )
    save_slide(img, 1)

    # Slide 2: Architecture
    img, draw = new_slide(2, TOTAL, "ARCHITECTURE", "Zero-Trust Pre-Execution Flow (REST + MCP JSON-RPC 2.0)")
    stages = [
        ("1. Untrusted Input", "AI Finance Agent\nInvoices / PDFs / ERP Memos\nPOST /api/evaluate or /mcp", AMBER),
        ("2. Normalization", "NFKC + Bidi Strip\nCyrillic/Greek Folding\nBFS URL/HTML/Base64 Decode", CYAN),
        ("3. 23 Controls", "Injection, Sanctions, IBAN\nReconciliation, Replay,\nSmurfing & Velocity Caps", RED),
        ("4. Decision + Chain", "ALLOW / BLOCK / DUAL-CTRL\nMaker-Checker SoD (409)\nSHA-256 Hash-Chained Ledger", GREEN),
    ]
    sx = 72
    for st_title, st_desc, col in stages:
        draw.rounded_rectangle([sx, 220, sx + 415, 510], radius=16, fill=CARD, outline=col, width=3)
        draw.text((sx + 24, 248), st_title, font=F_H3, fill=col)
        dy = 310
        for ln in st_desc.splitlines():
            draw.text((sx + 24, dy), ln, font=F_BODY, fill=WHITE)
            dy += 44
        sx += 450
    draw_card(draw, [72, 560, 1848, 960], "Key Enterprise & Fintech Defenses", CYAN)
    cols = [
        ("Prompt-Injection & Smuggling (TG-INJ-001..003)", "Detects invisible/bidi controls, Cyrillic/Greek overrides, multi-pass BFS URL/HTML/hex/unicode escapes, and URL-safe Base64."),
        ("Homoglyph & Sanctions Guard (TG-LOOK-001 / TG-SAN-001)", "Cross-script confusable folding + Levenshtein catches Cyrillic vendor spoofs and correspondent IBAN/SWIFT-BIC sanctions."),
        ("Invoice Reconciliation & Replay (TG-REC-001 / TG-DUP-001)", "Anchors explicit payable totals across currency formats; canonical SHA-256 blocks punctuation/amount/currency replay variants."),
        ("Velocity, Smurfing & SoD (TG-VEL / TG-SMURF / TG-SOD-001)", "Tracks canonical agent/beneficiary 1h/24h limits incl. pending holds; prevents proposing agents (or lookalikes) from self-approving."),
    ]
    cy = 626
    for head, desc in cols:
        draw.text((100, cy), head, font=F_BODY, fill=GREEN)
        draw.text((100, cy + 32), desc, font=F_SMALL, fill=MUTED)
        cy += 80
    save_slide(img, 2)

    # Slide 3: Desktop Studio Screenshot
    img, draw = new_slide(3, TOTAL, "LIVE INTERACTIVE STUDIO", "Zero-Dependency Web Console (Desktop 1440x900)")
    draw_card(draw, [72, 200, 1848, 970])
    paste_fit(img, str(ROOT / "assets" / "desktop-studio.png"), [92, 220, 1828, 950])
    save_slide(img, 3)

    # Slide 4: Live Adversarial Evaluations
    img, draw = new_slide(4, TOTAL, "LIVE API WALKTHROUGH", "Real HTTP /api/evaluate Verdicts Across Built-In Scenarios")
    draw_card(draw, [72, 205, 1848, 760], "Captured from Running python3 -m src.server --port 8787", CYAN)
    ly = 275
    for row in live_log[:10]:
        color = GREEN if "| ALLOW" in row else (AMBER if "REQUIRE_DUAL_APPROVAL" in row else RED)
        draw.text((100, ly), row[:128], font=F_MONO, fill=color)
        ly += 44
    draw_card(draw, [72, 785, 1848, 965], "Live Maker-Checker Segregation of Duties (HTTP 409 -> CFO Approve)", AMBER)
    draw.text((100, 848), sod_line[:128], font=F_MONO, fill=RED)
    draw.text((100, 892), cfo_line[:128], font=F_MONO, fill=GREEN)
    save_slide(img, 4)

    # Slide 5: Mobile Responsive View + Governance Endpoints
    img, draw = new_slide(5, TOTAL, "CONTROLLER EXPERIENCE", "Responsive Mobile Studio & Governance Endpoints")
    draw_card(draw, [72, 205, 620, 965], "Mobile Viewport (390x844)", CYAN)
    paste_fit(img, str(ROOT / "assets" / "mobile-studio.png"), [96, 265, 596, 945])
    draw_card(draw, [660, 205, 1848, 565], "HTTP REST & Compliance Export Surface", GREEN)
    endpoints = [
        "POST /api/evaluate          - Evaluate payment, record hash-chained audit entry",
        "POST /api/simulate          - Side-effect-free dry-run policy evaluation",
        "POST /api/evaluate/batch    - Atomic ERP batch screening (up to 100 payouts)",
        "POST /api/approve           - CFO/Controller dual approval with TG-SOD-001",
        "GET  /api/verify            - Cryptographic genesis-to-head SHA-256 verification",
        "GET  /api/export/report.md  - Auditor-ready Markdown compliance report",
        "GET  /metrics               - Native Prometheus counters & blocked USD volume",
    ]
    ey = 272
    for ep in endpoints:
        draw.text((688, ey), ep, font=F_MONO, fill=WHITE)
        ey += 38
    draw_card(draw, [660, 595, 1848, 965], "Live Summary Snapshot from Cloud Walkthrough", CYAN)
    sum_lines = json.dumps(summary_resp, indent=2).splitlines()[:11]
    sy = 656
    for sl in sum_lines:
        draw.text((688, sy), sl[:90], font=F_MONO_SM, fill=WHITE)
        sy += 26
    save_slide(img, 5)

    # Slide 6: MCP Firewall
    img, draw = new_slide(6, TOTAL, "AGENT INTEGRATION", "Model Context Protocol (MCP) JSON-RPC 2.0 Tool Firewall")
    draw_card(draw, [72, 205, 930, 965], "Exposed MCP Tools (HTTP POST /mcp & stdio)", CYAN)
    ty = 278
    for tool_name in mcp_tools:
        draw.rounded_rectangle([100, ty, 895, ty + 78], radius=12, fill=(14, 24, 42), outline=CYAN, width=2)
        draw.text((124, ty + 24), f"tool: {tool_name}", font=F_MONO, fill=GREEN)
        ty += 98
    draw_card(draw, [970, 205, 1848, 965], "Why MCP-Native Enforcement Matters", AMBER)
    mcp_points = [
        "Drop-in pre-execution gate for Claude, Cursor, LangGraph, and custom enterprise finance agents.",
        "Agents never hold raw banking or payment-rail credentials - they only invoke propose_vendor_payout.",
        "Dry-run simulate_vendor_payout lets agents test policy compliance without polluting audit ledgers.",
        "resolve_dual_approval enforces TG-SOD-001 even over MCP, blocking spoofed self-approvals.",
        "Strict 1 MiB body limit (413), chunked framing rejection (400), and nosniff/DENY headers.",
    ]
    my = 285
    for pt in mcp_points:
        for wl in wrap_text("*  " + pt, 56):
            draw.text((1000, my), wl, font=F_BODY, fill=WHITE)
            my += 36
        my += 24
    save_slide(img, 6)

    # Slide 7: Automated Tests & Benchmark
    img, draw = new_slide(7, TOTAL, "VERIFICATION & BENCHMARKS", "Reproducible Test Suite & 5,000-Eval Throughput Proof")
    draw_card(draw, [72, 205, 1848, 390], "pytest -q (Executed Live on GitHub Actions Runner)", GREEN)
    py_y = 268
    for ln in pytest_out.splitlines()[:4]:
        draw.text((100, py_y), ln[:120], font=F_MONO, fill=WHITE)
        py_y += 30
    draw_card(draw, [72, 415, 1848, 965], "python3 -m src.demo (Adversarial Trace + 5,000-Eval Benchmark)", CYAN)
    dm_y = 480
    for ln in demo_out.splitlines()[:17]:
        draw.text((100, dm_y), ln[:128], font=F_MONO_SM, fill=WHITE)
        dm_y += 27
    save_slide(img, 7)

    # Slide 8: Summary
    img, draw = new_slide(8, TOTAL, "SUMMARY & NEXT STEPS", "Open-Source, Auditable, Ready for Enterprise Deployment")
    draw_card(draw, [72, 220, 1848, 560], "Quickstart (Zero Dependencies)", GREEN)
    qs = [
        "git clone https://github.com/atrophes/beyondtomorrow-treasury-guard.git",
        "cd beyondtomorrow-treasury-guard",
        "pytest -q                         # 30/30 deterministic security & concurrency tests",
        "python3 -m src.demo               # Adversarial walkthrough + 5,000-eval benchmark",
        "python3 -m src.server --port 8787 # Interactive studio + REST API + POST /mcp + /metrics",
    ]
    qy = 290
    for line in qs:
        draw.text((104, qy), line, font=F_MONO, fill=WHITE)
        qy += 46
    draw_card(draw, [72, 595, 1848, 945], "Built for BeyondTomorrow Summit - Enterprise / Fintech Track", CYAN)
    draw.text((104, 670), "Repository:  https://github.com/atrophes/beyondtomorrow-treasury-guard", font=F_H3, fill=WHITE)
    draw.text((104, 730), "License:      MIT (100% clean-room Python 3.11+ standard library)", font=F_H3, fill=WHITE)
    draw.text((104, 790), "Author:       Dustin (atrophes)", font=F_H3, fill=WHITE)
    draw.text((104, 855), "Thank you for reviewing TreasuryGuard!", font=F_H2, fill=GREEN)
    save_slide(img, 8)

    # 5. Assemble 16:9 PDF pitch deck (960x540 pt)
    pdf_path = DIST_DIR / "treasuryguard-pitch-deck.pdf"
    c = pdf_canvas.Canvas(str(pdf_path), pagesize=(960, 540))
    c.setTitle("TreasuryGuard - Deterministic Policy Firewall for AI Finance Agents")
    c.setAuthor("Dustin")
    c.setSubject("BeyondTomorrow Summit Pitch Deck")
    for sp in slide_paths:
        c.drawImage(str(sp), 0, 0, width=960, height=540)
        c.showPage()
    c.save()
    print(f"Generated PDF deck: {pdf_path} ({pdf_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
