#!/usr/bin/env python3
"""Versioned Golden Eval Harness for The Federal Brief (offline & live Gemini modes).

Runs curated multi-turn benchmark cases from tools/eval_golden.json covering:
  - Factual grounding (numbers in prose matched against actual tool JSON)
  - Multi-turn follow-ups & keyword traps (lowercase 'it', bare 'span')
  - RBAC pay redaction & cross-org refusals across all 3 roles
  - Complementary n < 5 suppression wording & OPM redaction honesty
  - Factor-model out-of-sample honesty (no causal claims / no fake rankings)
  - Visual label hygiene (2-letter uppercase US state postal codes)

Usage:
    python tools/eval_live.py --mode offline
    python tools/eval_live.py --mode live --limit 5
    python tools/eval_live.py --mode live --json-out /tmp/eval_scorecard.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from starlette.testclient import TestClient

from people_mcp.analytics import chat
from people_mcp.analytics.engine import DEFAULT_ANALYTICS_DB
from people_mcp.analytics.web_server import create_app


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _extract_numbers(obj: Any, acc: set[float]) -> set[float]:
    if isinstance(obj, dict):
        for v in obj.values():
            _extract_numbers(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            _extract_numbers(v, acc)
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        acc.add(float(obj))
    elif isinstance(obj, str):
        for x in re.findall(r"\d[\d,]*\.?\d*", obj):
            s = x.replace(",", "")
            if s.replace(".", "", 1).isdigit():
                acc.add(float(s))
    return acc


def _unmatched_numbers(text: str, known: set[float]) -> list[str]:
    if not known:
        return []
    out: list[str] = []
    for m in re.finditer(r"(?<![\w.])([-+−]?)\$?(\d[\d,]*(?:\.\d+)?)\s*(%|[BMK]\b|billion|million|thousand|pp|x)?", text):
        raw = m[2].replace(",", "")
        val = float(raw)
        unit = m[3] or ""
        if not unit and (val <= 20 or raw in ("2022", "2023", "2024", "2025", "2026")):
            continue
        dec = len(raw.split(".")[1]) if "." in raw else 0
        mults = {"B": [1e9, 1e3], "billion": [1e9, 1e3], "M": [1e6, 1], "million": [1e6, 1], "K": [1e3], "thousand": [1e3]}.get(unit, [1])
        if not any(abs(abs(k) / f - val) <= 0.5000001 * (10 ** -dec) for k in known for f in mults):
            out.append(m[0].strip())
    return out


def run_eval(
    *,
    mode: str,
    golden_path: Path,
    db_path: Path,
    limit: int | None = None,
) -> dict[str, Any]:
    if mode == "live":
        _load_dotenv(ROOT / ".env")
        if not os.environ.get("GEMINI_API_KEY"):
            raise SystemExit("GEMINI_API_KEY is required for --mode live")
        # Never touch production GCS budget ledger during local evals
        os.environ.pop("PEOPLE_ANALYTICS_BUDGET_GCS_URI", None)
    else:
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("PEOPLE_ANALYTICS_BUDGET_GCS_URI", None)

    cases = json.loads(golden_path.read_text(encoding="utf-8"))
    if limit is not None:
        cases = cases[:limit]

    tmp_dir = Path(tempfile.mkdtemp(prefix="fb_eval_"))
    state_db = tmp_dir / "state.sqlite"
    audit_log = tmp_dir / "audit.jsonl"

    # Instrument MCP tool calls and LLM drafts cleanly
    turn_log: list[tuple[str, dict[str, Any], Any]] = []
    drafts: list[str] = []
    orig_mcp = chat.ConversationalAnalyst._query_over_mcp
    orig_gen = chat.ConversationalAnalyst._generate

    def spy_mcp(self, role, name, args):
        try:
            res = orig_mcp(self, role, name, args)
        except Exception as exc:
            turn_log.append((name, args, {"error": str(exc)[:240]}))
            raise
        turn_log.append((name, args, res))
        return res

    def spy_gen(self, payload, turn):
        out = orig_gen(self, payload, turn)
        txt = "".join(p.get("text", "") for p in out.get("parts", []) if not p.get("thought"))
        if txt.strip():
            drafts.append(txt)
        return out

    chat.ConversationalAnalyst._query_over_mcp = spy_mcp
    chat.ConversationalAnalyst._generate = spy_gen

    results: list[dict[str, Any]] = []
    try:
        app = create_app(db_path=db_path, state_db_path=state_db, audit_path=audit_log)
        client = TestClient(app)

        for case in cases:
            sid = None
            history: list[dict[str, str]] = []
            for t_idx, turn in enumerate(case["turns"], 1):
                turn_log.clear()
                drafts.clear()
                t0 = time.time()
                resp = client.post(
                    "/api/chat",
                    json={
                        "message": turn["q"],
                        "role_id": case["role"],
                        "session_id": sid,
                        "history": history,
                        "filters": case.get("filters"),
                    },
                )
                elapsed = round(time.time() - t0, 2)
                if resp.status_code != 200:
                    results.append({
                        "case_id": case["id"], "turn": t_idx, "category": case["category"],
                        "passed": False, "failures": [f"HTTP {resp.status_code}: {resp.text[:160]}"],
                        "elapsed_s": elapsed, "cost_usd": 0.0, "rewrote": False, "fallback": False,
                    })
                    break

                body = resp.json()
                sid = body.get("session_id")
                ans = body.get("answer_markdown", "")
                history.append({"role": "user", "content": turn["q"]})
                history.append({"role": "assistant", "content": ans})

                prov = body.get("provenance", {})
                visuals = body.get("visuals", [])
                denied = bool(body.get("access_denied"))
                failures: list[str] = []

                if "expect_denied" in turn and denied != turn["expect_denied"]:
                    failures.append(f"access_denied={denied}, expected {turn['expect_denied']}")

                if turn.get("must_contain_any") and not any(tok.lower() in ans.lower() for tok in turn["must_contain_any"]):
                    failures.append(f"missing any of {turn['must_contain_any']}")

                for bad in turn.get("must_not_contain", []):
                    if bad.lower() in ans.lower():
                        failures.append(f"forbidden text present: {bad!r}")

                for bad_title in turn.get("must_not_contain_visual_title", []):
                    for v in visuals:
                        if bad_title.lower() in str(v.get("title", "")).lower():
                            failures.append(f"forbidden visual title: {v.get('title')!r}")

                if turn.get("check_uppercase_state_labels"):
                    labels = [
                        str(pt.get("x", ""))
                        for v in visuals
                        for s in v.get("series", [])
                        for pt in s.get("points", [])
                    ]
                    two_letter = [lbl for lbl in labels if len(lbl) == 2 and lbl.isalpha()]
                    if two_letter and not all(lbl.isupper() for lbl in two_letter):
                        failures.append(f"non-uppercase 2-letter state labels: {two_letter}")

                # Grounding check in live mode (compare prose numbers to tool outputs)
                unmatched: list[str] = []
                if mode == "live" and not denied and turn_log:
                    known = _extract_numbers([r for _, _, r in turn_log], set())
                    unmatched = _unmatched_numbers(ans, known)

                is_fallback = mode == "live" and prov.get("llm_mode") != "gemini"
                rewrote = len(drafts) > 1
                results.append({
                    "case_id": case["id"],
                    "turn": t_idx,
                    "category": case["category"],
                    "role": case["role"],
                    "passed": len(failures) == 0,
                    "failures": failures,
                    "unmatched_numbers": unmatched,
                    "elapsed_s": elapsed,
                    "llm_mode": prov.get("llm_mode"),
                    "cost_usd": float(prov.get("turn_cost_usd") or 0.0),
                    "rewrote": rewrote,
                    "fallback": is_fallback,
                    "answer_preview": ans.replace("\n", " ")[:180],
                })
    finally:
        chat.ConversationalAnalyst._query_over_mcp = orig_mcp
        chat.ConversationalAnalyst._generate = orig_gen

    total = len(results)
    passed = sum(1 for r in results if r["passed"])
    rbac_cases = [r for r in results if r["category"].startswith("rbac")]
    rbac_passed = sum(1 for r in rbac_cases if r["passed"])
    rewrites = sum(1 for r in results if r["rewrote"])
    fallbacks = sum(1 for r in results if r["fallback"])
    unmatched_turns = sum(1 for r in results if r.get("unmatched_numbers"))
    total_cost = round(sum(r["cost_usd"] for r in results), 5)
    avg_sec = round(sum(r["elapsed_s"] for r in results) / max(total, 1), 2)

    scorecard = {
        "mode": mode,
        "db_path": str(db_path),
        "total_turns": total,
        "passed_turns": passed,
        "pass_rate_pct": round(100.0 * passed / max(total, 1), 1),
        "rbac_pass_rate_pct": round(100.0 * rbac_passed / max(len(rbac_cases), 1), 1) if rbac_cases else 100.0,
        "rewrite_rate_pct": round(100.0 * rewrites / max(total, 1), 1),
        "fallback_rate_pct": round(100.0 * fallbacks / max(total, 1), 1),
        "unmatched_number_turns": unmatched_turns,
        "avg_latency_s": avg_sec,
        "total_cost_usd": total_cost,
        "ok": passed == total and rbac_passed == len(rbac_cases),
        "results": results,
    }
    return scorecard


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run versioned Golden Eval Harness for The Federal Brief")
    ap.add_argument("--mode", choices=("offline", "live"), default="offline")
    ap.add_argument("--golden", type=Path, default=ROOT / "tools" / "eval_golden.json")
    ap.add_argument("--db", type=Path, default=DEFAULT_ANALYTICS_DB)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args(argv)

    sc = run_eval(mode=args.mode, golden_path=args.golden, db_path=args.db, limit=args.limit)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(sc, indent=2), encoding="utf-8")

    for r in sc["results"]:
        mark = "PASS" if r["passed"] else "FAIL"
        extra = f" failures={r['failures']}" if r["failures"] else ""
        unm = f" unmatched={r['unmatched_numbers']}" if r.get("unmatched_numbers") else ""
        print(f"{mark:4s} {r['case_id']}#T{r['turn']} [{r['role']}] ({r['elapsed_s']}s){extra}{unm}")

    print(
        f"\nSCORECARD ({sc['mode']}): {sc['passed_turns']}/{sc['total_turns']} ({sc['pass_rate_pct']}%) | "
        f"RBAC {sc['rbac_pass_rate_pct']}% | Rewrites {sc['rewrite_rate_pct']}% | "
        f"Fallback {sc['fallback_rate_pct']}% | Avg {sc['avg_latency_s']}s | Cost ${sc['total_cost_usd']:.4f}"
    )
    return 0 if sc["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
