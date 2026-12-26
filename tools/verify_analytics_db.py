#!/usr/bin/env python3
"""Independent raw-to-warehouse verification & OPM anomaly gate for analytics.duckdb.

Recomputes headline figures straight from data/raw/*.parquet (bypassing build_db.py)
and asserts exact agreement against both DuckDB cubes and PeopleAnalyticsEngine.
Also runs automated month-over-month OPM source-anomaly checks (sudden tenure jumps,
component duplication spikes, blank appointment-code spikes) so future OPM drops
surface regressions automatically instead of silently corrupting answers.

Usage:
    python tools/verify_analytics_db.py
    python tools/verify_analytics_db.py --json-out /tmp/analytics_verify.json
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import duckdb

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from people_mcp.analytics.engine import DEFAULT_ANALYTICS_DB, PeopleAnalyticsEngine
from people_mcp.analytics.governance import get_role

DEPT_AGENCY_MAP: dict[str, tuple[str, ...]] = {
    "DOD": ("AF", "AR", "DD", "NV"),
    "HS": ("HS",),
    "TR": ("TR",),
    "HE": ("HE",),
    "AG": ("AG",),
    "CM": ("CM",),
    "DL": ("DL",),
}
ALL_AGENCIES = tuple(a for ags in DEPT_AGENCY_MAP.values() for a in ags)
DYNAMICS_MONTHS = (
    "202509", "202510", "202511", "202512",
    "202601", "202602", "202603", "202604", "202605", "202606", "202607", "202608", "202609",
)

# Documented OPM source-file quirks (surfaced as warnings, not silent surprises).
KNOWN_HEADCOUNT_SWINGS: set[tuple[str, str]] = {
    ("DOD", "202510"), ("HS", "202510"), ("TR", "202510"), ("HE", "202510"),
    ("AG", "202510"), ("CM", "202510"), ("DL", "202510"),  # Sep 30 2025 DRP wave leaves Oct count
}


@dataclass
class CheckItem:
    section: str
    name: str
    status: str  # PASS | FAIL | WARN
    expected: Any = None
    actual: Any = None
    detail: str = ""


def _parquet_for(dataset: str, month: str, raw_dir: Path) -> str:
    matches = sorted(glob.glob(str(raw_dir / f"{dataset}_{month}_*.parquet")))
    if not matches:
        raise FileNotFoundError(f"Missing raw parquet for {dataset} {month} in {raw_dir}")
    return matches[-1]


def _dept_case_sql(col: str = "agency_code") -> str:
    return (
        f"CASE WHEN {col} IN ('AF','AR','DD','NV') THEN 'DOD' ELSE {col} END"
    )


def verify_analytics_db(
    db_path: Path = DEFAULT_ANALYTICS_DB,
    raw_dir: Path = RAW,
    *,
    strict_anomalies: bool = False,
) -> dict[str, Any]:
    checks: list[CheckItem] = []

    def add(section: str, name: str, ok: bool, expected: Any = None, actual: Any = None, detail: str = "") -> None:
        checks.append(CheckItem(section, name, "PASS" if ok else "FAIL", expected, actual, detail))

    def warn(section: str, name: str, detail: str, expected: Any = None, actual: Any = None) -> None:
        status = "FAIL" if strict_anomalies else "WARN"
        checks.append(CheckItem(section, name, status, expected, actual, detail))

    if not db_path.exists():
        raise FileNotFoundError(f"Analytics DuckDB not found: {db_path}")

    raw_con = duckdb.connect()
    db_con = duckdb.connect(str(db_path), read_only=True)
    ag_list = ", ".join(f"'{a}'" for a in ALL_AGENCIES)
    dept_case = _dept_case_sql("agency_code")

    # ------------------------------------------------------------------
    # 1. RAW PARQUET -> WAREHOUSE RECONCILIATION
    # ------------------------------------------------------------------
    emp_start_pq = _parquet_for("employment", "202508", raw_dir)
    emp_end_pq = _parquet_for("employment", "202609", raw_dir)
    sep_pqs = [_parquet_for("separations", m, raw_dir) for m in DYNAMICS_MONTHS]
    acc_pqs = [_parquet_for("accessions", m, raw_dir) for m in DYNAMICS_MONTHS]

    # Opening & latest headcount by department
    for label, pq_path, table_name, period in (
        ("opening_202508", emp_start_pq, "employment_start", "202508"),
        ("latest_202609", emp_end_pq, "employment_latest", "202609"),
    ):
        raw_by_dept = dict(
            raw_con.execute(
                f"SELECT {dept_case} AS d, SUM(CAST(count AS BIGINT))::BIGINT "
                f"FROM read_parquet('{pq_path}') WHERE agency_code IN ({ag_list}) GROUP BY 1"
            ).fetchall()
        )
        db_by_dept = dict(
            db_con.execute(f"SELECT department_code, SUM(cnt)::BIGINT FROM {table_name} GROUP BY 1").fetchall()
        )
        cube_by_dept = dict(
            db_con.execute(
                "SELECT department_code, SUM(headcount)::BIGINT FROM cube_monthly_org WHERE period = ? GROUP BY 1",
                [period],
            ).fetchall()
        )
        add("raw_reconciliation", f"{label}_total_atomic", sum(raw_by_dept.values()) == sum(db_by_dept.values()),
            sum(raw_by_dept.values()), sum(db_by_dept.values()))
        add("raw_reconciliation", f"{label}_total_cube", sum(raw_by_dept.values()) == sum(cube_by_dept.values()),
            sum(raw_by_dept.values()), sum(cube_by_dept.values()))
        for dept in DEPT_AGENCY_MAP:
            add("raw_reconciliation", f"{label}_{dept}", raw_by_dept.get(dept) == db_by_dept.get(dept) == cube_by_dept.get(dept),
                raw_by_dept.get(dept), {"atomic": db_by_dept.get(dept), "cube": cube_by_dept.get(dept)})

    # Key scoped bureaus (NOAA CM54, Census CM63, IRS TR93)
    for code, bureau_name in (("CM54", "NOAA"), ("CM63", "Census"), ("TR93", "IRS")):
        raw_b = raw_con.execute(
            f"SELECT SUM(CAST(count AS BIGINT))::BIGINT FROM read_parquet('{emp_end_pq}') WHERE agency_subelement_code = ?",
            [code],
        ).fetchone()[0]
        db_b = db_con.execute(
            "SELECT SUM(cnt)::BIGINT FROM employment_latest WHERE sub_agency_code = ?", [code]
        ).fetchone()[0]
        add("raw_reconciliation", f"latest_bureau_{bureau_name}_{code}", raw_b == db_b, raw_b, db_b)

    # 13-month Separations, DRP, and Accessions by department
    raw_seps = {
        r[0]: (int(r[1]), int(r[2]))
        for r in raw_con.execute(
            f"SELECT {dept_case} AS d, SUM(CAST(count AS BIGINT))::BIGINT, "
            f"SUM(CASE WHEN drp_indicator = 'Y' THEN CAST(count AS BIGINT) ELSE 0 END)::BIGINT "
            f"FROM read_parquet({sep_pqs!r}, union_by_name=true) "
            f"WHERE agency_code IN ({ag_list}) AND personnel_action_effective_date_yyyymm BETWEEN '202509' AND '202609' "
            f"GROUP BY 1"
        ).fetchall()
    }
    db_seps = {
        r[0]: (int(r[1]), int(r[2]))
        for r in db_con.execute(
            "SELECT department_code, SUM(cnt)::BIGINT, "
            "SUM(CASE WHEN drp_indicator = 'Y' THEN cnt ELSE 0 END)::BIGINT "
            "FROM separations GROUP BY 1"
        ).fetchall()
    }
    cube_seps = {
        r[0]: (int(r[1]), int(r[2]))
        for r in db_con.execute(
            "SELECT department_code, SUM(seps_total)::BIGINT, SUM(seps_drp)::BIGINT "
            "FROM cube_monthly_org WHERE period BETWEEN '202509' AND '202609' GROUP BY 1"
        ).fetchall()
    }
    for dept in DEPT_AGENCY_MAP:
        add("raw_reconciliation", f"seps_13m_{dept}", raw_seps.get(dept) == db_seps.get(dept) == cube_seps.get(dept),
            raw_seps.get(dept), {"atomic": db_seps.get(dept), "cube": cube_seps.get(dept)})

    raw_accs = dict(
        raw_con.execute(
            f"SELECT {dept_case} AS d, SUM(CAST(count AS BIGINT))::BIGINT "
            f"FROM read_parquet({acc_pqs!r}, union_by_name=true) "
            f"WHERE agency_code IN ({ag_list}) AND personnel_action_effective_date_yyyymm BETWEEN '202509' AND '202609' "
            f"GROUP BY 1"
        ).fetchall()
    )
    db_accs = dict(db_con.execute("SELECT department_code, SUM(cnt)::BIGINT FROM accessions GROUP BY 1").fetchall())
    cube_accs = dict(
        db_con.execute(
            "SELECT department_code, SUM(hires_total)::BIGINT FROM cube_monthly_org "
            "WHERE period BETWEEN '202509' AND '202609' GROUP BY 1"
        ).fetchall()
    )
    for dept in DEPT_AGENCY_MAP:
        add("raw_reconciliation", f"accs_13m_{dept}", raw_accs.get(dept) == db_accs.get(dept) == cube_accs.get(dept),
            raw_accs.get(dept), {"atomic": db_accs.get(dept), "cube": cube_accs.get(dept)})

    # Employee-level median pay & paid-record count in 202609 (plus 100% DoD redaction check)
    raw_pay = {
        r[0]: (int(r[1]), None if r[2] is None else int(round(float(r[2]))))
        for r in raw_con.execute(
            f"SELECT {dept_case} AS d, "
            f"SUM(CASE WHEN TRY_CAST(annualized_adjusted_basic_pay AS INTEGER) IS NOT NULL THEN CAST(count AS BIGINT) ELSE 0 END)::BIGINT, "
            f"QUANTILE_CONT(TRY_CAST(annualized_adjusted_basic_pay AS INTEGER), 0.5) "
            f"  FILTER (WHERE TRY_CAST(annualized_adjusted_basic_pay AS INTEGER) IS NOT NULL) "
            f"FROM read_parquet('{emp_end_pq}') WHERE agency_code IN ({ag_list}) GROUP BY 1"
        ).fetchall()
    }
    db_pay = {
        r[0]: (int(r[1]), None if r[2] is None else int(round(float(r[2]))))
        for r in db_con.execute(
            "SELECT department_code, "
            "SUM(CASE WHEN annual_pay IS NOT NULL THEN cnt ELSE 0 END)::BIGINT, "
            "QUANTILE_CONT(annual_pay, 0.5) FILTER (WHERE annual_pay IS NOT NULL) "
            "FROM employment_latest GROUP BY 1"
        ).fetchall()
    }
    for dept in DEPT_AGENCY_MAP:
        add("raw_reconciliation", f"pay_latest_{dept}", raw_pay.get(dept) == db_pay.get(dept),
            raw_pay.get(dept), db_pay.get(dept))
    add("raw_reconciliation", "dod_100pct_pay_redacted", db_pay.get("DOD") == (0, None), (0, None), db_pay.get("DOD"))

    # ------------------------------------------------------------------
    # 2. INTERNAL CUBE, FEVS & ENGINE LAYER CONSISTENCY
    # ------------------------------------------------------------------
    org_totals = db_con.execute(
        "SELECT SUM(CASE WHEN period='202609' THEN headcount ELSE 0 END)::BIGINT, "
        "SUM(hires_total)::BIGINT, SUM(seps_total)::BIGINT, SUM(seps_drp)::BIGINT, SUM(seps_core_vol_quit)::BIGINT "
        "FROM cube_monthly_org"
    ).fetchone()
    fn_totals = db_con.execute(
        "SELECT SUM(CASE WHEN period='202609' THEN headcount ELSE 0 END)::BIGINT, "
        "SUM(hires_total)::BIGINT, SUM(seps_total)::BIGINT, SUM(seps_drp)::BIGINT, SUM(seps_core_vol_quit)::BIGINT "
        "FROM cube_monthly_org_function"
    ).fetchone()
    add("cube_consistency", "org_vs_function_cube_totals", org_totals == fn_totals, org_totals, fn_totals)

    info = db_con.execute(
        "SELECT employees_start, employees_latest, accessions_13m, separations_13m, fevs_matched_subagencies "
        "FROM analytics_build_info LIMIT 1"
    ).fetchone()
    actual_info = (
        int(db_con.execute("SELECT SUM(cnt) FROM employment_start").fetchone()[0]),
        int(db_con.execute("SELECT SUM(cnt) FROM employment_latest").fetchone()[0]),
        int(db_con.execute("SELECT SUM(cnt) FROM accessions").fetchone()[0]),
        int(db_con.execute("SELECT SUM(cnt) FROM separations").fetchone()[0]),
        int(db_con.execute("SELECT COUNT(*) FROM fevs_subagency WHERE fevs_match_level='sub_agency'").fetchone()[0]),
    )
    add("cube_consistency", "build_info_matches_tables", tuple(info) == actual_info, actual_info, tuple(info))

    bad_fevs = db_con.execute(
        "SELECT COUNT(*) FROM fevs_subagency "
        "WHERE eei_overall < 0 OR eei_overall > 100 OR pay_satisfaction < 0 OR pay_satisfaction > 100"
    ).fetchone()[0]
    add("cube_consistency", "fevs_scores_in_0_100", bad_fevs == 0, 0, bad_fevs)
    add("cube_consistency", "fevs_matched_bureaus_floor", actual_info[4] >= 80, ">=80", actual_info[4])

    # Layer 1 Engine API check against raw totals
    engine = PeopleAnalyticsEngine(db_path=db_path)
    ent = engine.query_workforce_summary(get_role("enterprise_analyst"), group_by="department", window="13m")
    eng_hc = sum(r["headcount"] for r in ent["rows"])
    eng_seps = sum(r["separations"] for r in ent["rows"])
    eng_drp = sum(r["drp_exits"] for r in ent["rows"])
    add("engine_layer", "enterprise_summary_matches_raw",
        (eng_hc, eng_seps, eng_drp) == (actual_info[1], actual_info[3], sum(v[1] for v in raw_seps.values())),
        (actual_info[1], actual_info[3], sum(v[1] for v in raw_seps.values())),
        (eng_hc, eng_seps, eng_drp))

    # ------------------------------------------------------------------
    # 3. AUTOMATED OPM MONTH-OVER-MONTH DATA QUALITY ANOMALY GATES
    # ------------------------------------------------------------------
    # (a) Single-month tenure jump (> 0.8 yrs in one month indicates OPM definition shift, like military-time jump)
    tenure_series = db_con.execute(
        "SELECT period, SUM(tenure_sum) / NULLIF(SUM(tenure_n), 0) AS avg_tenure "
        "FROM cube_monthly_org GROUP BY 1 ORDER BY 1"
    ).fetchall()
    big_tenure_jumps = []
    for (p1, t1), (p2, t2) in zip(tenure_series, tenure_series[1:]):
        if t1 is not None and t2 is not None and abs(t2 - t1) > 0.8:
            big_tenure_jumps.append((p1, p2, round(t1, 2), round(t2, 2), round(t2 - t1, 2)))
    if big_tenure_jumps:
        warn(
            "opm_anomalies",
            "monthly_tenure_jump",
            f"Single-month average tenure jumped >0.8 yrs (rebuild analytics.duckdb with leave-date formula if stale): {big_tenure_jumps}",
            "<= 0.8 yrs/mo",
            big_tenure_jumps,
        )
    else:
        add("opm_anomalies", "monthly_tenure_jump", True, "<= 0.8 yrs/mo", "max jump <= 0.8 yrs")

    # (b) Undocumented single-month headcount swings (> 8% MoM in any department outside Oct 2025 DRP wave)
    dept_series = db_con.execute(
        "SELECT department_code, period, SUM(headcount)::BIGINT FROM cube_monthly_org GROUP BY 1,2 ORDER BY 1,2"
    ).fetchall()
    by_d: dict[str, list[tuple[str, int]]] = {}
    for d, p, hc in dept_series:
        by_d.setdefault(d, []).append((p, int(hc)))
    unexpected_swings = []
    for d, pts in by_d.items():
        for (p1, h1), (p2, h2) in zip(pts, pts[1:]):
            if h1 <= 0:
                continue
            pct = 100.0 * (h2 - h1) / h1
            if abs(pct) > 8.0 and (d, p2) not in KNOWN_HEADCOUNT_SWINGS:
                unexpected_swings.append((d, p1, p2, round(pct, 2)))
    if unexpected_swings:
        warn("opm_anomalies", "undocumented_mom_headcount_swing",
             f"Unexpected >8% single-month department swing: {unexpected_swings}", "none", unexpected_swings)
    else:
        add("opm_anomalies", "undocumented_mom_headcount_swing", True, "none", "none")

    # (c) Blank / unknown appointment stability spike in latest snapshot (>10k rows flags OPM Sep 2026 quirk)
    unk_start = int(db_con.execute(
        "SELECT COALESCE(SUM(cnt), 0) FROM employment_start WHERE appointment_stability IN ('Other / Unknown', 'Unknown') OR appointment_stability IS NULL"
    ).fetchone()[0])
    unk_end = int(db_con.execute(
        "SELECT COALESCE(SUM(cnt), 0) FROM employment_latest WHERE appointment_stability IN ('Other / Unknown', 'Unknown') OR appointment_stability IS NULL"
    ).fetchone()[0])
    if unk_end - unk_start > 10_000:
        warn(
            "opm_anomalies",
            "latest_unknown_appointment_spike",
            f"Unknown/blank appointment_stability rose from {unk_start:,} (202508) to {unk_end:,} (202609) — documented OPM Sep 2026 quirk",
            f"delta <= 10,000",
            {"start": unk_start, "end": unk_end, "delta": unk_end - unk_start},
        )
    else:
        add("opm_anomalies", "latest_unknown_appointment_spike", True, "delta <= 10,000", {"start": unk_start, "end": unk_end})

    db_con.close()
    raw_con.close()

    passed = sum(1 for c in checks if c.status == "PASS")
    failed = sum(1 for c in checks if c.status == "FAIL")
    warned = sum(1 for c in checks if c.status == "WARN")
    return {
        "ok": failed == 0,
        "db_path": str(db_path),
        "summary": {"total": len(checks), "passed": passed, "warned": warned, "failed": failed},
        "checks": [asdict(c) for c in checks],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify analytics.duckdb against raw OPM parquets + anomaly gates")
    ap.add_argument("--db", type=Path, default=DEFAULT_ANALYTICS_DB)
    ap.add_argument("--raw", type=Path, default=RAW)
    ap.add_argument("--strict-anomalies", action="store_true", help="Treat OPM anomaly warnings as hard failures")
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args(argv)

    report = verify_analytics_db(args.db, args.raw, strict_anomalies=args.strict_anomalies)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s = report["summary"]
    for c in report["checks"]:
        if c["status"] != "PASS":
            print(f"{c['status']:4s} [{c['section']}] {c['name']}: expected={c['expected']} actual={c['actual']} {c['detail']}")
    print(f"ANALYTICS VERIFY: {s['passed']}/{s['total']} PASS, {s['warned']} WARN, {s['failed']} FAIL")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
