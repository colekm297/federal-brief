"""Governed Executive Workforce Brief generator (zero-hallucination, RBAC-enforced).

Computes a structured executive report for the active role, time window, and optional
filters using only governed PeopleAnalyticsEngine queries (every count double-checked
by proof/gate.py, every small cell suppressed at n < 5, and pay redacted for roles
without compensation access).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .chat import ConversationalAnalyst
from .entities import _fmt_int, _fmt_usd, _short_name
from .governance import AnalyticsRole
from .registry import period_month_name, resolve_window
from .taxonomy import DEPARTMENT_LABELS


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


def generate_executive_report(
    analyst: ConversationalAnalyst,
    role: AnalyticsRole,
    *,
    window: str = "13m",
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an executive brief with KPIs, ranked insights, and pinnable charts."""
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

    # 1. Core Workforce Summary (headcount, net change, hires, separations, DRP, quits)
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

    # 2. Monthly Trajectory
    trend_res = engine.query_monthly_trend(
        role,
        window=window,
        department_codes=depts,
        major_functions=funcs,
    )

    # 3. Compensation / Payroll Impact (ONLY when role permits pay)
    payroll_res: dict[str, Any] | None = None
    if role.can_see_pay:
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

    # 4. 2024 FEVS Climate
    fevs_res: dict[str, Any] | None = None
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

    # 5. AI Exposure & Skills
    ai_res: dict[str, Any] | None = None
    try:
        ai_res = engine.query_skills_ai(
            role,
            group_by="major_function",
            department_codes=depts,
            limit=10,
        )
    except Exception:
        ai_res = None

    # --- Build Headline KPI Strip ---
    kpis: list[dict[str, Any]] = [
        {
            "label": "Active workforce",
            "value": _fmt_int(hc_end),
            "delta": f"{net_chg:+,} ({_fmt_pct(net_pct, signed=True)})" if isinstance(net_chg, int) else "—",
            "detail": f"{base_m} to {end_m}",
            "tone": "down" if isinstance(net_chg, int) and net_chg < 0 else ("up" if isinstance(net_chg, int) and net_chg > 0 else "neutral"),
        },
        {
            "label": "Total separations",
            "value": _fmt_int(seps),
            "delta": f"{_fmt_int(drp)} DRP, {_fmt_int(quits)} quits" if drp is not None and quits is not None else "Suppressed",
            "detail": f"{start_m} – {end_m}",
            "tone": "neutral",
        },
        {
            "label": "Hires & backfill",
            "value": _fmt_int(hires),
            "delta": f"{backfill:.0f} hires per 100 exits" if backfill is not None else "—",
            "detail": f"{start_m} – {end_m}",
            "tone": "up" if backfill is not None and backfill >= 100 else "neutral",
        },
    ]

    # KPI 4: Pay / Payroll (RBAC-strict)
    if not role.can_see_pay:
        kpis.append({
            "label": "Compensation",
            "value": "Redacted",
            "delta": "Hidden by role access",
            "detail": f"{role.short_label} cannot view pay",
            "tone": "muted",
        })
    elif payroll_res and payroll_res.get("totals"):
        pt = payroll_res["totals"]
        drp_m = pt.get("drp_reported_payroll_m")
        drp_rep = pt.get("drp_pay_reported") or 0
        drp_tot = pt.get("drp_exits") or 0
        delta_m = pt.get("active_payroll_delta_m")
        if drp_m and drp_rep > 0:
            kpis.append({
                "label": "Reported DRP base payroll",
                "value": _fmt_money_m(drp_m),
                "delta": f"{_fmt_int(drp_rep)} of {_fmt_int(drp_tot)} exits reported",
                "detail": "Non-redacted OPM base+locality pay",
                "tone": "neutral",
            })
        elif delta_m is not None:
            kpis.append({
                "label": "Active base payroll delta",
                "value": _fmt_money_m(delta_m),
                "delta": f"End {_fmt_money_m(pt.get('active_payroll_end_m'))}",
                "detail": "Non-redacted OPM base+locality pay",
                "tone": "down" if delta_m < 0 else "up",
            })
        else:
            kpis.append({
                "label": "Compensation",
                "value": "Redacted by OPM",
                "delta": "0% public salary records",
                "detail": "OPM withholds salary in this scope",
                "tone": "muted",
            })

    # KPI 5: 2024 FEVS Engagement
    fevs_rows = [r for r in (fevs_res or {}).get("rows") or [] if r.get("eei_overall") is not None]
    if fevs_rows:
        weighted_resp = sum(int(r.get("fevs_respondents") or 0) for r in fevs_rows)
        avg_eei = (
            sum(float(r["eei_overall"]) * max(1, int(r.get("fevs_respondents") or 1)) for r in fevs_rows)
            / max(1, sum(max(1, int(r.get("fevs_respondents") or 1)) for r in fevs_rows))
        )
        top_f = max(fevs_rows, key=lambda r: float(r["eei_overall"]))
        kpis.append({
            "label": "2024 survey engagement",
            "value": f"{avg_eei:.1f}%",
            "delta": f"Top: {_short_name(top_f['name'])} ({top_f['eei_overall']:.1f}%)",
            "detail": f"OPM FEVS ({_fmt_int(weighted_resp)} responses)",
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

    # --- Build Ranked Zero-Hallucination Insights ---
    insights: list[dict[str, str]] = []

    if isinstance(hc_start, int) and isinstance(hc_end, int) and isinstance(net_chg, int):
        direction = "shrank" if net_chg < 0 else ("grew" if net_chg > 0 else "held steady")
        insights.append({
            "tag": "Headcount",
            "headline": f"Workforce {direction} by {abs(net_chg):,} ({_fmt_pct(net_pct, signed=True)})",
            "body": (
                f"Active employment moved from {_fmt_int(hc_start)} in {base_m} to {_fmt_int(hc_end)} in {end_m}. "
                f"Across {start_m}–{end_m}, {_fmt_int(hires)} hires offset {_fmt_int(seps)} separations"
                + (f" ({backfill:.0f} hires per 100 exits)." if backfill is not None else ".")
            ),
        })

    # Biggest movers (using real rows sorted by net_change and net_change_pct)
    movers = [r for r in rows_hc if isinstance(r.get("net_change"), int) and (r.get("headcount") or 0) >= 25]
    if len(movers) >= 2:
        biggest_drop = min(movers, key=lambda r: r["net_change"])
        biggest_gain = max(movers, key=lambda r: r["net_change"])
        drop_pct = biggest_drop.get("net_change_pct")
        parts = []
        if biggest_drop["net_change"] < 0:
            parts.append(
                f"{_short_name(biggest_drop['name'])} recorded the largest net reduction "
                f"({biggest_drop['net_change']:+,}, {_fmt_pct(drop_pct, signed=True)})"
            )
        if biggest_gain["net_change"] > 0:
            parts.append(
                f"{_short_name(biggest_gain['name'])} led growth "
                f"({biggest_gain['net_change']:+,}, {_fmt_pct(biggest_gain.get('net_change_pct'), signed=True)})"
            )
        if parts:
            insights.append({
                "tag": "Biggest movers",
                "headline": f"Sharp divergence across {entity_plural}",
                "body": "; ".join(parts) + ".",
            })

    # DRP vs Voluntary Quits + Peak Timing (combined into one tight takeaway so desktop renders a balanced 2x2 grid)
    t_sum = trend_res.get("summary") or {}
    if isinstance(drp, int) and isinstance(quits, int) and isinstance(seps, int) and seps > 0:
        drp_share = 100.0 * drp / seps
        quit_share = 100.0 * quits / seps
        peak_note = ""
        if t_sum.get("max_drp_month") and (t_sum.get("max_drp_exits") or 0) > 0:
            peak_m = period_month_name(str(t_sum["max_drp_month"]).replace("-", ""))
            peak_note = (
                f" DRP exits peaked in {peak_m} ({_fmt_int(t_sum['max_drp_exits'])}), while hires exceeded "
                f"separations in {t_sum.get('months_hires_exceed_seps', 0)} of {t_sum.get('total_months', 0)} months."
            )
        insights.append({
            "tag": "Exit mix & timing",
            "headline": f"DRP buyouts accounted for {drp_share:.1f}% of all exits",
            "body": (
                f"Deferred Resignations totaled {_fmt_int(drp)} exits compared with {_fmt_int(quits)} "
                f"core voluntary quits ({quit_share:.1f}% of separations) during {start_m}–{end_m}.{peak_note}"
            ),
        })

    # AI exposure highlight
    ai_rows = [r for r in (ai_res or {}).get("rows") or [] if r.get("ai_exposure_pct") is not None]
    if ai_rows:
        top_ai = max(ai_rows, key=lambda r: float(r["ai_exposure_pct"]))
        insights.append({
            "tag": "AI exposure",
            "headline": f"{_short_name(top_ai['name'])} shows the highest observed AI exposure",
            "body": (
                f"Observed AI task exposure averages {float(top_ai['ai_exposure_pct']):.1f}% in "
                f"{_short_name(top_ai['name'])} ({_fmt_int(top_ai.get('headcount'))} active staff, "
                f"O*NET 31.1 & Anthropic Economic Index)."
            ),
        })

    # --- Build 4 Pinnable Charts (reusing ConversationalAnalyst chart builders!) ---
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
    if rows_hc:
        visuals.append(
            analyst._build_summary_chart(
                summary_hc,
                "headcount_change",
                {"tool": "workforce_summary", "visual_kind": "chart", "args": {**sum_args, "chart_mode": "headcount_change"}},
            )
        )

    if trend_res.get("rows"):
        t_args = {k: v for k, v in {"window": window, "department_codes": depts, "major_functions": funcs}.items() if v is not None}
        visuals.append(
            analyst._build_trend_chart(
                trend_res,
                {"tool": "monthly_trend", "visual_kind": "chart", "args": t_args},
            )
        )

    if rows_hc:
        visuals.append(
            analyst._build_summary_chart(
                summary_hc,
                "drp_vs_quit",
                {"tool": "workforce_summary", "visual_kind": "chart", "args": {**sum_args, "chart_mode": "drp_vs_quit"}},
            )
        )

    # 4th chart: Reported DRP Payroll (if allowed + non-empty), else FEVS Climate, else AI Exposure
    fourth_added = False
    if role.can_see_pay and payroll_res and payroll_res.get("rows"):
        has_num_pay = any(
            (r.get("drp_reported_payroll_m") or 0) > 0 and not r.get("suppressed")
            for r in payroll_res["rows"]
        )
        if has_num_pay:
            p_args = {
                k: v
                for k, v in {
                    "group_by": "department" if group_by == "department" else ("sub_agency" if group_by == "sub_agency" else "major_function"),
                    "window": window,
                    "department_codes": depts,
                    "limit": 10,
                }.items()
                if v is not None
            }
            visuals.append(
                analyst._build_payroll_impact_chart(
                    payroll_res,
                    {"tool": "payroll_impact", "visual_kind": "chart", "args": p_args},
                    mode="drp_payroll",
                )
            )
            fourth_added = True

    if not fourth_added and fevs_rows:
        f_args = {
            k: v
            for k, v in {
                "level": "sub_agency" if (role.scope_level == "sub_agency_code" or depts) else "department",
                "department_codes": depts,
                "limit": 10,
            }.items()
            if v is not None
        }
        visuals.append(
            analyst._build_fevs_chart(
                fevs_res,  # type: ignore[arg-type]
                {"tool": "fevs_climate", "visual_kind": "chart", "args": f_args},
            )
        )
        fourth_added = True

    if not fourth_added and ai_rows:
        a_args = {k: v for k, v in {"group_by": "major_function", "department_codes": depts, "limit": 10}.items() if v is not None}
        visuals.append(
            analyst._build_ai_chart(
                ai_res,  # type: ignore[arg-type]
                {"tool": "skills_ai", "visual_kind": "chart", "args": a_args},
            )
        )

    caveats: list[str] = []
    for src in (summary_hc, payroll_res, fevs_res):
        for c in (src or {}).get("caveats") or []:
            text = str(c).strip()
            if not text or any(text in existing or existing in text for existing in caveats):
                continue
            caveats.append(text)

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
        "caveats": caveats[:4],
        "datasets": summary_hc.get("datasets") or ["OPM Federal Workforce Data"],
    }
