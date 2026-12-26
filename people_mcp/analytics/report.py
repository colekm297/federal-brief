"""Governed 6-Pillar Executive Workforce Brief generator (zero-hallucination, RBAC-enforced).

Computes a balanced multi-domain executive brief for the active role, time window, and optional
filters using only governed PeopleAnalyticsEngine queries across all six analytical pillars:
  1. Workforce & Flows (headcount, net change, hiring backfill)
  2. Compensation & Pay Structure (median/P90/P25 pay, supervisor premium — strictly RBAC-gated)
  3. Engagement & Culture (OPM FEVS 2024 climate + 2022–2024 trajectory)
  4. AI Exposure & Skills (O*NET 31.1 + Anthropic Economic Index automation vs. augmentation)
  5. Demographics & Org Structure (age/retirement cliff, tenure, manager span of control)
  6. Statistical Drivers (cross-validated bureau model with honest held-out R² and 95% CIs)
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .chat import ConversationalAnalyst
from .entities import _fmt_int, _fmt_usd, _short_name
from .governance import AnalyticsRole
from .registry import period_month_name, resolve_window
from .taxonomy import DEPARTMENT_LABELS

_AGE_55_PLUS = {"55-59", "60-64", "65 OR MORE", "65+", "55-59 yrs", "60-64 yrs", "65+ yrs"}
_TENURE_20_PLUS = {"20+ yrs", "20-24 yrs", "25-29 yrs", "30+ yrs", "20-24", "25-29", "30+"}


def _fmt_pct(v: float | None, *, signed: bool = False) -> str:
    if v is None:
        return "Suppressed"
    return f"{v:+.1f}%" if signed else f"{v:.1f}%"


def _fmt_money_m(millions: float | None) -> str:
    if millions is None:
        return "Redacted"
    val = float(millions)
    sign = "-" if val < 0 else ""
    av = abs(val)
    if av >= 1000:
        return f"{sign}${av / 1000:.2f}B"
    return f"{sign}${av:.1f}M"


def _fmt_k_usd(val: float | None) -> str:
    if val is None:
        return "Redacted"
    v = float(val)
    if abs(v) >= 1000:
        return f"${v / 1000:.1f}K"
    return f"${round(v):,}"


def generate_executive_report(
    analyst: ConversationalAnalyst,
    role: AnalyticsRole,
    *,
    window: str = "13m",
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a 6-pillar executive brief with balanced KPIs, insights, and distinct pinnable visuals."""
    engine = analyst.engine
    flt = filters or {}
    dept_filter = str(flt.get("department") or "").strip().upper() or None
    func_filter = str(flt.get("major_function") or "").strip() or None

    depts = [dept_filter] if (dept_filter and role.scope_level == "enterprise") else None
    funcs = [func_filter] if func_filter else None

    if role.scope_level == "sub_agency_code":
        group_by = "major_function"
        entity_plural = "functions"
    elif depts:
        group_by = "sub_agency"
        entity_plural = "bureaus"
    else:
        group_by = "department"
        entity_plural = "agencies"

    base_p, dyn_s, dyn_e, win_label = resolve_window(window)
    base_m = period_month_name(base_p)
    start_m = period_month_name(dyn_s)
    end_m = period_month_name(dyn_e)

    # 1. Pillar 1 — Workforce & Flows (headcount, net change, hires, separations, span of control)
    summary_hc = engine.query_workforce_summary(
        role,
        group_by=group_by,
        window=window,
        department_codes=depts,
        major_functions=funcs,
        include_pay=role.can_see_pay,
        sort_by="headcount",
        limit=12,
    )
    totals = summary_hc.get("totals") or {}
    rows_hc = [r for r in summary_hc.get("rows") or [] if not r.get("suppressed")]

    hc_end = totals.get("total_headcount")
    hc_start = totals.get("total_start_headcount")
    net_chg = totals.get("total_net_change")
    net_pct = totals.get("total_net_change_pct")
    seps = totals.get("total_seps")
    drp = totals.get("total_drp_exits")
    quits = totals.get("total_core_vol_quits")
    hires = totals.get("total_hires")
    backfill = (100.0 * hires / seps) if (isinstance(hires, (int, float)) and isinstance(seps, (int, float)) and seps > 0) else None

    # Weighted manager span of control from visible rows
    span_rows = [r for r in rows_hc if isinstance(r.get("span_of_control"), (int, float)) and (r.get("headcount") or 0) > 0]
    weighted_span: float | None = None
    if span_rows:
        weighted_span = sum(float(r["span_of_control"]) * int(r["headcount"]) for r in span_rows) / sum(int(r["headcount"]) for r in span_rows)

    # Scope title
    if role.scope_level == "sub_agency_code":
        scope_title = role.label
    elif depts:
        scope_title = DEPARTMENT_LABELS.get(depts[0]) or _short_name(rows_hc[0].get("department") if rows_hc else depts[0])
    else:
        n_depts = len(engine.list_departments())
        scope_title = f"Federal Civilian Workforce ({n_depts} Agencies)"
    if funcs:
        scope_title = f"{scope_title} — {funcs[0]}"

    # 2. Pillar 2 — Compensation & Pay Structure (STRICTLY gated by role.can_see_pay)
    pay_res: dict[str, Any] | None = None
    payroll_res: dict[str, Any] | None = None
    if role.can_see_pay:
        try:
            pay_res = engine.query_pay_analysis(
                role,
                cut_by="major_function",
                department_codes=depts,
                limit=12,
            )
        except Exception:
            pay_res = None
        try:
            payroll_res = engine.query_payroll_impact(
                role,
                group_by="department" if group_by == "department" else ("sub_agency" if group_by == "sub_agency" else "major_function"),
                window=window,
                department_codes=depts,
                limit=10,
            )
        except Exception:
            payroll_res = None

    pay_rows = [
        r for r in (pay_res or {}).get("rows") or []
        if not r.get("suppressed") and isinstance(r.get("pay_median"), (int, float)) and (r.get("pay_reported_hc") or 0) > 0
    ]

    # 3. Pillar 3 — Engagement & Culture (OPM FEVS 2024 + 2022–2024 History where role allows)
    fevs_res: dict[str, Any] | None = None
    fevs_hist_res: dict[str, Any] | None = None
    try:
        fevs_level = "sub_agency" if (role.scope_level == "sub_agency_code" or depts) else "department"
        fevs_res = engine.query_fevs_climate(
            role,
            level=fevs_level,
            department_codes=depts,
            limit=50,
        )
    except Exception:
        fevs_res = None
    try:
        fevs_hist_res = engine.query_fevs_history(role, department_codes=depts)
    except Exception:
        fevs_hist_res = None

    fevs_rows = [r for r in (fevs_res or {}).get("rows") or [] if r.get("eei_overall") is not None]
    fevs_weighted_resp = sum(int(r.get("fevs_respondents") or 0) for r in fevs_rows)
    avg_eei: float | None = None
    avg_leaders: float | None = None
    avg_supervisors: float | None = None
    avg_workload: float | None = None
    if fevs_rows:
        w_sum = max(1, sum(max(1, int(r.get("fevs_respondents") or 1)) for r in fevs_rows))
        avg_eei = sum(float(r["eei_overall"]) * max(1, int(r.get("fevs_respondents") or 1)) for r in fevs_rows) / w_sum
        l_rows = [r for r in fevs_rows if r.get("eei_leaders_lead") is not None]
        if l_rows:
            avg_leaders = sum(float(r["eei_leaders_lead"]) * max(1, int(r.get("fevs_respondents") or 1)) for r in l_rows) / max(1, sum(max(1, int(r.get("fevs_respondents") or 1)) for r in l_rows))
        s_rows = [r for r in fevs_rows if r.get("eei_supervisors") is not None]
        if s_rows:
            avg_supervisors = sum(float(r["eei_supervisors"]) * max(1, int(r.get("fevs_respondents") or 1)) for r in s_rows) / max(1, sum(max(1, int(r.get("fevs_respondents") or 1)) for r in s_rows))
        wk_rows = [r for r in fevs_rows if r.get("workload_reasonable") is not None]
        if wk_rows:
            avg_workload = sum(float(r["workload_reasonable"]) * max(1, int(r.get("fevs_respondents") or 1)) for r in wk_rows) / max(1, sum(max(1, int(r.get("fevs_respondents") or 1)) for r in wk_rows))

    # 4. Pillar 4 — AI Exposure & Skills (O*NET 31.1 + Anthropic Economic Index)
    ai_res: dict[str, Any] | None = None
    try:
        ai_res = engine.query_skills_ai(
            role,
            group_by="major_function",
            department_codes=depts,
            limit=12,
        )
    except Exception:
        ai_res = None

    ai_rows = [r for r in (ai_res or {}).get("rows") or [] if r.get("ai_exposure_pct") is not None and (r.get("headcount") or 0) > 0]
    weighted_ai: float | None = None
    weighted_auto: float | None = None
    weighted_aug: float | None = None
    if ai_rows:
        ai_hc = sum(int(r["headcount"]) for r in ai_rows)
        if ai_hc > 0:
            weighted_ai = sum(float(r["ai_exposure_pct"]) * int(r["headcount"]) for r in ai_rows) / ai_hc
            auto_rows = [r for r in ai_rows if r.get("automation_share_pct") is not None and r.get("augmentation_share_pct") is not None]
            if auto_rows:
                ahc = sum(int(r["headcount"]) for r in auto_rows)
                weighted_auto = sum(float(r["automation_share_pct"]) * int(r["headcount"]) for r in auto_rows) / ahc
                weighted_aug = sum(float(r["augmentation_share_pct"]) * int(r["headcount"]) for r in auto_rows) / ahc

    # 5. Pillar 5 — Demographics & Org Structure (age/retirement cliff + tenure)
    age_res: dict[str, Any] | None = None
    tenure_res: dict[str, Any] | None = None
    try:
        age_res = engine.query_snapshot_cut(role, dimension="age_bracket", department_codes=depts)
    except Exception:
        age_res = None
    try:
        tenure_res = engine.query_snapshot_cut(role, dimension="tenure_band", department_codes=depts)
    except Exception:
        tenure_res = None

    age_rows = [r for r in (age_res or {}).get("rows") or [] if not r.get("suppressed") and isinstance(r.get("headcount"), int)]
    age_total = sum(int(r["headcount"]) for r in age_rows)
    age_55_hc = sum(int(r["headcount"]) for r in age_rows if str(r.get("name", "")).strip() in _AGE_55_PLUS)
    age_55_pct = (100.0 * age_55_hc / age_total) if age_total > 0 else None

    tenure_rows = [r for r in (tenure_res or {}).get("rows") or [] if not r.get("suppressed") and isinstance(r.get("headcount"), int)]
    tenure_total = sum(int(r["headcount"]) for r in tenure_rows)
    tenure_20_hc = sum(int(r["headcount"]) for r in tenure_rows if str(r.get("name", "")).strip() in _TENURE_20_PLUS)
    tenure_20_pct = (100.0 * tenure_20_hc / tenure_total) if tenure_total > 0 else None

    # 6. Pillar 6 — Statistical Drivers (Cross-validated bureau model)
    driver_res: dict[str, Any] | None = None
    try:
        driver_res = engine.run_driver_attribution(role, outcome="drp_takeup_rate")
    except Exception:
        driver_res = None

    # =========================================================================
    # BUILD 6 BALANCED HEADLINE KPIs (1 PER ANALYTICAL DOMAIN)
    # =========================================================================
    kpis: list[dict[str, Any]] = []

    # KPI 1: Workforce & Flows
    kpis.append({
        "label": "Active workforce",
        "value": _fmt_int(hc_end),
        "delta": f"{net_chg:+,} ({_fmt_pct(net_pct, signed=True)})" if isinstance(net_chg, int) else "—",
        "detail": (
            f"{base_m} to {end_m} | {backfill:.0f} hires per 100 exits"
            if backfill is not None else f"{base_m} to {end_m}"
        ),
        "tone": "down" if isinstance(net_chg, int) and net_chg < 0 else ("up" if isinstance(net_chg, int) and net_chg > 0 else "neutral"),
    })

    # KPI 2: Compensation & Pay Structure (RBAC-strict!)
    if not role.can_see_pay:
        kpis.append({
            "label": "Compensation",
            "value": "Redacted",
            "delta": "Hidden by role access",
            "detail": f"{role.short_label} cannot view pay",
            "tone": "muted",
        })
    elif pay_rows:
        rep_hc = sum(int(r["pay_reported_hc"]) for r in pay_rows)
        w_med = sum(float(r["pay_median"]) * int(r["pay_reported_hc"]) for r in pay_rows) / max(1, rep_hc)
        top_pay = max(pay_rows, key=lambda r: float(r["pay_median"]))
        cov_pct = (pay_res or {}).get("public_pay_coverage_pct")
        kpis.append({
            "label": "Median annual pay",
            "value": _fmt_usd(w_med),
            "delta": f"Top: {_short_name(top_pay['name'])} ({_fmt_k_usd(top_pay['pay_median'])})",
            "detail": (
                f"Public pay coverage {float(cov_pct):.0f}% | Sep 2026"
                if isinstance(cov_pct, (int, float)) else "Reported base+locality pay | Sep 2026"
            ),
            "tone": "neutral",
        })
    else:
        kpis.append({
            "label": "Compensation",
            "value": "Redacted by OPM",
            "delta": "0% public salary records",
            "detail": "OPM withholds salary in this scope",
            "tone": "muted",
        })

    # KPI 3: Engagement & Climate (OPM FEVS)
    if fevs_rows and avg_eei is not None:
        deltas = (fevs_hist_res or {}).get("deltas_2022_to_2024") or []
        if len(fevs_rows) == 1 and avg_workload is not None:
            fevs_delta_line = f"Leaders Lead {avg_leaders:.1f}%, Workload {avg_workload:.1f}%" if avg_leaders is not None else f"Workload {avg_workload:.1f}%"
        elif deltas:
            decl = len((fevs_hist_res or {}).get("departments_declining_eei") or [])
            fevs_delta_line = f"{len(deltas) - decl} of {len(deltas)} agencies improved (2022–2024)"
        else:
            top_f = max(fevs_rows, key=lambda r: float(r["eei_overall"]))
            fevs_delta_line = f"Top: {_short_name(top_f['name'])} ({top_f['eei_overall']:.1f}%)"
        kpis.append({
            "label": "2024 survey engagement",
            "value": f"{avg_eei:.1f}%",
            "delta": fevs_delta_line,
            "detail": f"OPM FEVS ({_fmt_int(fevs_weighted_resp)} responses)",
            "tone": "neutral",
        })
    else:
        kpis.append({
            "label": "2024 survey engagement",
            "value": "Not in OPM FEVS",
            "delta": "Agency not in public PRDF",
            "detail": "No OPM FEVS score published",
            "tone": "muted",
        })

    # KPI 4: AI Exposure & Skills
    if ai_rows and weighted_ai is not None:
        top_ai = max(ai_rows, key=lambda r: float(r["ai_exposure_pct"]))
        split_txt = (
            f"{weighted_aug:.0f}% augment, {weighted_auto:.0f}% automate"
            if weighted_aug is not None and weighted_auto is not None
            else "O*NET 31.1 & Anthropic Economic Index"
        )
        kpis.append({
            "label": "Observed AI exposure",
            "value": f"{weighted_ai:.1f}%",
            "delta": f"Top: {_short_name(top_ai['name'])} ({float(top_ai['ai_exposure_pct']):.1f}%)",
            "detail": split_txt,
            "tone": "neutral",
        })
    else:
        kpis.append({
            "label": "Observed AI exposure",
            "value": "—",
            "delta": "No mapped functions",
            "detail": "O*NET 31.1 & Anthropic Economic Index",
            "tone": "muted",
        })

    # KPI 5: Demographics & Structure (Retirement Cliff & Span of Control)
    if age_55_pct is not None:
        span_line = f"Span: {weighted_span:.1f} ICs per manager" if weighted_span is not None else "Active Sep 2026 structure"
        ten_detail = (
            f"20+ yr tenure: {tenure_20_pct:.1f}% | Sep 2026"
            if tenure_20_pct is not None else "Age 55+ share | Sep 2026"
        )
        kpis.append({
            "label": "Age 55+ workforce",
            "value": f"{age_55_pct:.1f}%",
            "delta": span_line,
            "detail": ten_detail,
            "tone": "neutral",
        })
    else:
        kpis.append({
            "label": "Manager span of control",
            "value": f"{weighted_span:.1f}:1" if weighted_span is not None else "—",
            "delta": "ICs per supervisor/manager",
            "detail": "Active Sep 2026 snapshot",
            "tone": "neutral",
        })

    # KPI 6: Exits & Cross-Validated Bureau Model
    if isinstance(seps, int) and seps > 0 and isinstance(drp, int) and isinstance(quits, int):
        drp_pct_sh = 100.0 * drp / seps
        quit_pct_sh = 100.0 * quits / seps
        cv_r2 = (driver_res or {}).get("cv_r_squared")
        n_units = (driver_res or {}).get("sample_units")
        drv_detail = (
            f"DRP bureau CV R² = {cv_r2:.2f} ({n_units} bureaus)"
            if isinstance(cv_r2, (int, float)) and n_units
            else f"{start_m} to {end_m}"
        )
        kpis.append({
            "label": "Exits & driver fit",
            "value": _fmt_int(seps),
            "delta": f"{drp_pct_sh:.1f}% DRP, {quit_pct_sh:.1f}% quits",
            "detail": drv_detail,
            "tone": "neutral",
        })
    else:
        kpis.append({
            "label": "Total separations",
            "value": _fmt_int(seps) if seps is not None else "Suppressed",
            "delta": f"{start_m} to {end_m}",
            "detail": "OPM separations",
            "tone": "neutral",
        })

    # =========================================================================
    # BUILD 6 ZERO-HALLUCINATION TAKEAWAYS (1 PER DOMAIN)
    # =========================================================================
    insights: list[dict[str, str]] = []

    # 1. Workforce & Flows
    if isinstance(hc_start, int) and isinstance(hc_end, int) and isinstance(net_chg, int):
        direction = "shrank" if net_chg < 0 else ("grew" if net_chg > 0 else "held steady")
        movers = [r for r in rows_hc if isinstance(r.get("net_change"), int) and (r.get("headcount") or 0) >= 25]
        mover_note = ""
        if len(movers) >= 2:
            drop_r = min(movers, key=lambda r: r["net_change"])
            gain_r = max(movers, key=lambda r: r["net_change"])
            bits = []
            if drop_r["net_change"] < 0:
                bits.append(f"{_short_name(drop_r['name'])} fell {drop_r['net_change']:,} ({_fmt_pct(drop_r.get('net_change_pct'), signed=True)})")
            if gain_r["net_change"] > 0:
                bits.append(f"{_short_name(gain_r['name'])} added {gain_r['net_change']:+,} ({_fmt_pct(gain_r.get('net_change_pct'), signed=True)})")
            if bits:
                mover_note = " " + "; ".join(bits) + "."
        insights.append({
            "tag": "Workforce & flows",
            "headline": f"Workforce {direction} by {abs(net_chg):,} ({_fmt_pct(net_pct, signed=True)})",
            "body": (
                f"Active employment moved from {_fmt_int(hc_start)} in {base_m} to {_fmt_int(hc_end)} in {end_m}, "
                f"with {_fmt_int(hires)} hires offsetting {_fmt_int(seps)} separations"
                + (f" ({backfill:.0f} hires per 100 exits)." if backfill is not None else ".")
                + mover_note
            ),
        })

    # 2. Compensation & Pay Structure (STRICTLY RBAC-enforced)
    if not role.can_see_pay:
        insights.append({
            "tag": "Compensation & pay",
            "headline": "Pay benchmarks restricted under active role",
            "body": (
                f"{role.label} access enforces server-side pay redaction across charts, tables, and exports. "
                "Switch to an analyst or HRBP role to compare salary medians, P90/P25 dispersion, and payroll shifts."
            ),
        })
    elif pay_rows:
        hi_p = max(pay_rows, key=lambda r: float(r["pay_median"]))
        lo_p = min(pay_rows, key=lambda r: float(r["pay_median"]))
        sup_rows = [r for r in pay_rows if isinstance(r.get("supervisor_premium_pct"), (int, float))]
        sup_note = ""
        if sup_rows:
            top_sup = max(sup_rows, key=lambda r: float(r["supervisor_premium_pct"]))
            sup_note = f" Supervisor pay premiums reach +{float(top_sup['supervisor_premium_pct']):.1f}% in {_short_name(top_sup['name'])}."
        drp_pay_note = ""
        pt = (payroll_res or {}).get("totals") or {}
        if pt.get("drp_reported_payroll_m") and (pt.get("drp_pay_reported") or 0) > 0:
            drp_pay_note = (
                f" Reported base payroll associated with DRP exits totals {_fmt_money_m(pt['drp_reported_payroll_m'])} "
                f"({ _fmt_int(pt['drp_pay_reported']) } of { _fmt_int(pt.get('drp_exits')) } exits with public salaries)."
            )
        insights.append({
            "tag": "Compensation & pay",
            "headline": f"Median pay spans {_fmt_k_usd(lo_p['pay_median'])} to {_fmt_k_usd(hi_p['pay_median'])} across functions",
            "body": (
                f"{_short_name(hi_p['name'])} leads reported pay at {_fmt_usd(hi_p['pay_median'])} median "
                f"(P90 {_fmt_usd(hi_p.get('pay_p90'))}, {float(hi_p.get('p90_p25_ratio') or 0):.2f}x P90/P25 spread), "
                f"versus {_fmt_usd(lo_p['pay_median'])} in {_short_name(lo_p['name'])}.{sup_note}{drp_pay_note}"
            ),
        })
    else:
        insights.append({
            "tag": "Compensation & pay",
            "headline": "Public salary records are redacted by OPM in this scope",
            "body": "OPM withholds individual salary records for 100% of Defense civilians and most Homeland Security security roles, so no pay medians are reported here.",
        })

    # 3. Engagement & Culture (OPM FEVS)
    if fevs_rows and avg_eei is not None:
        gap_note = ""
        if avg_supervisors is not None and avg_leaders is not None:
            gap_note = (
                f" Employees rate immediate supervisors much higher ({avg_supervisors:.1f}%) "
                f"than senior leadership ({avg_leaders:.1f}%)."
            )
        wk_note = f" Workload sustainability stands at {avg_workload:.1f}%." if avg_workload is not None else ""
        deltas = (fevs_hist_res or {}).get("deltas_2022_to_2024") or []
        hist_note = ""
        if deltas:
            worst_d = min(deltas, key=lambda d: float(d.get("eei_delta_22_24_pp") or 0))
            if float(worst_d.get("eei_delta_22_24_pp") or 0) < 0:
                hist_note = (
                    f" From 2022 to 2024, {_short_name(worst_d['name'])} saw the steepest engagement slide "
                    f"({float(worst_d['eei_delta_22_24_pp']):+.1f} pp)."
                )
        insights.append({
            "tag": "Engagement & climate",
            "headline": f"2024 weighted engagement averages {avg_eei:.1f}% across {_fmt_int(fevs_weighted_resp)} survey responses",
            "body": f"Official POSTWT-weighted OPM FEVS 2024 baseline prior to 2025 restructuring.{gap_note}{wk_note}{hist_note}",
        })

    # 4. AI Exposure & Skills
    if ai_rows and weighted_ai is not None:
        top_ai = max(ai_rows, key=lambda r: float(r["ai_exposure_pct"]))
        auto_p = top_ai.get("automation_share_pct")
        aug_p = top_ai.get("augmentation_share_pct")
        jz = top_ai.get("role_complexity_jz")
        mix_note = (
            f" Within that function, observed AI usage splits {float(aug_p):.1f}% augmentation (copilot) "
            f"versus {float(auto_p):.1f}% direct automation"
            + (f" at O*NET Job Zone {float(jz):.2f}." if isinstance(jz, (int, float)) else ".")
            if isinstance(auto_p, (int, float)) and isinstance(aug_p, (int, float))
            else " (O*NET 31.1 & Anthropic Economic Index)."
        )
        insights.append({
            "tag": "AI exposure & skills",
            "headline": f"{_short_name(top_ai['name'])} leads observed AI task exposure at {float(top_ai['ai_exposure_pct']):.1f}%",
            "body": (
                f"Workforce-wide observed AI exposure averages {weighted_ai:.1f}%, led by "
                f"{_short_name(top_ai['name'])} ({_fmt_int(top_ai.get('headcount'))} active staff).{mix_note}"
            ),
        })

    # 5. Demographics & Org Structure
    if age_55_pct is not None or weighted_span is not None:
        parts = []
        if age_55_pct is not None:
            parts.append(f"{age_55_pct:.1f}% of active employees are age 55 or older ({_fmt_int(age_55_hc)} staff)")
        if tenure_20_pct is not None:
            parts.append(f"{tenure_20_pct:.1f}% have 20+ years of federal service ({_fmt_int(tenure_20_hc)} staff)")
        if weighted_span is not None:
            parts.append(f"manager span of control averages {weighted_span:.1f} individual contributors per supervisor")
        head_txt = (
            f"{age_55_pct:.1f}% of staff are age 55+"
            + (f" with {weighted_span:.1f}:1 manager span" if weighted_span is not None else "")
            if age_55_pct is not None
            else f"Manager span of control averages {weighted_span:.1f}:1"
        )
        insights.append({
            "tag": "Demographics & structure",
            "headline": head_txt,
            "body": "In the September 2026 active snapshot, " + ", while ".join(parts[:2]) + (f"; {parts[2]}." if len(parts) > 2 else "."),
        })

    # 6. Statistical Drivers (Honest cross-validated bureau model)
    if driver_res:
        cv_r2 = driver_res.get("cv_r_squared")
        n_units = driver_res.get("sample_units")
        rels = driver_res.get("relationships") or []
        strongest = max(rels, key=lambda r: abs(float(r.get("correlation_r") or 0))) if rels else None
        corr_note = ""
        if strongest:
            corr_note = (
                f" Individually, {strongest['factor_label']} shows the strongest bureau-level correlation "
                f"(r = {float(strongest['correlation_r']):+.2f}, 95% range {float(strongest['correlation_r_95_low']):+.2f} "
                f"to {float(strongest['correlation_r_95_high']):+.2f})."
            )
        verdict_txt = str(driver_res.get("verdict") or "").strip()
        r2_head = (
            f"Bureau factor model shows CV R² = {cv_r2:.2f} across {n_units} matched bureaus"
            if isinstance(cv_r2, (int, float)) and n_units
            else "Cross-validated bureau factor model"
        )
        insights.append({
            "tag": "Statistical drivers",
            "headline": r2_head,
            "body": (verdict_txt or "Associations are evaluated across bureaus on held-out folds and do not prove individual causes.") + corr_note,
        })

    # =========================================================================
    # BUILD 6 DISTINCT, VERIFIED, PINNABLE VISUALS (1 PER PILLAR, ZERO DUPES!)
    # =========================================================================
    visuals: list[dict[str, Any]] = []

    sum_args = {
        k: v
        for k, v in {
            "group_by": group_by,
            "window": window,
            "department_codes": depts,
            "major_functions": funcs,
            "sort_by": "headcount",
            "limit": 10,
        }.items()
        if v is not None
    }

    # Visual 1 — Pillar 1: Workforce & Flows (Net Headcount Change %)
    if rows_hc:
        visuals.append(
            analyst._build_summary_chart(
                summary_hc,
                "headcount_change",
                {"tool": "workforce_summary", "visual_kind": "chart", "args": {**sum_args, "chart_mode": "headcount_change"}},
            )
        )

    # Visual 2 — Pillar 2: Compensation & Pay Structure (STRICTLY RBAC-gated; Span of Control fallback for non-pay roles!)
    if role.can_see_pay and pay_rows and pay_res:
        pay_args = {k: v for k, v in {"cut_by": "major_function", "department_codes": depts, "limit": 10}.items() if v is not None}
        visuals.append(
            analyst._build_pay_chart(
                pay_res,
                {"tool": "pay_analysis", "visual_kind": "chart", "args": pay_args},
            )
        )
    elif span_rows:
        visuals.append(
            analyst._build_summary_chart(
                summary_hc,
                "span_of_control",
                {"tool": "workforce_summary", "visual_kind": "chart", "args": {**sum_args, "chart_mode": "span_of_control"}},
            )
        )

    # Visual 3 — Pillar 3: Engagement & Culture (OPM FEVS 2024 Chart or Single-Bureau Scorecard Table)
    if fevs_rows and fevs_res:
        f_level = "sub_agency" if (role.scope_level == "sub_agency_code" or depts) else "department"
        f_args = {k: v for k, v in {"level": f_level, "department_codes": depts, "limit": 10}.items() if v is not None}
        if len(fevs_rows) >= 2:
            visuals.append(
                analyst._build_fevs_chart(
                    fevs_res,
                    {"tool": "fevs_climate", "visual_kind": "chart", "args": f_args},
                )
            )
        else:
            visuals.append(
                analyst._build_fevs_table(
                    fevs_res,
                    {"tool": "fevs_climate", "visual_kind": "table", "args": f_args},
                )
            )

    # Visual 4 — Pillar 4: AI Exposure & Skills (Observed AI Task Exposure by Major Function)
    if ai_rows and ai_res:
        a_args = {k: v for k, v in {"group_by": "major_function", "department_codes": depts, "limit": 10}.items() if v is not None}
        visuals.append(
            analyst._build_ai_chart(
                ai_res,
                {"tool": "skills_ai", "visual_kind": "chart", "args": a_args},
            )
        )

    # Visual 5 — Pillar 5: Demographics & Org Structure (Workforce Distribution by Age Bracket)
    if age_rows and age_res:
        c_args = {k: v for k, v in {"dimension": "age_bracket", "department_codes": depts}.items() if v is not None}
        visuals.append(
            analyst._build_cut_chart(
                age_res,
                {"tool": "snapshot_cut", "visual_kind": "chart", "args": c_args},
            )
        )

    # Visual 6 — Pillar 6: Statistical Drivers (Cross-Validated Bureau Factor / Survey Correlations with 95% CIs)
    if driver_res and (driver_res.get("drivers") or driver_res.get("relationships")):
        visuals.append(
            analyst._build_driver_chart(
                driver_res,
                {"tool": "driver_attribution", "visual_kind": "chart", "args": {"outcome": "drp_takeup_rate"}},
            )
        )

    caveats: list[str] = []
    for src in (summary_hc, pay_res, fevs_res, ai_res, driver_res):
        for c in (src or {}).get("caveats") or []:
            text = str(c).strip()
            if not text or any(text in existing or existing in text for existing in caveats):
                continue
            caveats.append(text)

    datasets: list[str] = []
    for src in (summary_hc, pay_res, fevs_res, ai_res, driver_res):
        for ds in (src or {}).get("datasets") or []:
            if ds and ds not in datasets:
                datasets.append(ds)

    return {
        "title": f"Executive Brief — {scope_title}",
        "subtitle": f"{win_label} | {role.label}",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "window": window,
        "window_label": win_label,
        "role_id": role.id,
        "role_label": role.label,
        "scope_summary": role.scope_summary,
        "pay_redacted": not role.can_see_pay,
        "kpis": kpis,
        "insights": insights,
        "visuals": visuals,
        "caveats": caveats[:5],
        "datasets": datasets or ["OPM Federal Workforce Data"],
    }
