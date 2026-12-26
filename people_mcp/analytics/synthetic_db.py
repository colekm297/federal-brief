"""Deterministic synthetic analytics.duckdb builder for CI and offline E2E tests.

Generates a small (<1 MB) DuckDB with the exact tables, cubes, and whitelisted
views expected by PeopleAnalyticsEngine, ConversationalAnalyst, and web_server.py
in under one second — with zero real OPM data or network access.

Built-in governance test fixtures:
  - All 7 departments (DOD, HS, TR, HE, AG, CM, DL) across all 14 months (202508-202609)
  - DOD pay 100% redacted (annual_pay IS NULL, pay_redacted_by_opm=TRUE)
  - Scoped bureaus: CM54 (NOAA), CM63 (U.S. Census Bureau), TR93 (IRS), AG11 (Forest Service)
  - NOAA (CM54) work schedules include Other (n=3) + Part-Time (n=22) + Full-Time (n=80)
    to exercise primary + secondary (complementary) n < 5 suppression
  - IRS (TR93) has large active headcount with 3 DRP exits in Q3 2026 to exercise
    per-measure pay suppression inside a large bureau

Usage:
    python -m people_mcp.analytics.synthetic_db --out /tmp/synthetic_analytics.duckdb
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import duckdb

from ..load import DYNAMICS_MONTHS, EMPLOYMENT_MONTHS
from .registry import MONTHLY_CUT_DIMENSIONS

_BUREAUS: list[tuple[str, str, str, str, str, str, int, int | None, bool]] = [
    # (dept_code, dept, agency_code, agency, sub_code, sub_agency, base_hc, base_pay, pay_redacted)
    ("DOD", "Department of Defense", "AR", "Department of the Army", "ARCE", "U.S. Army Corps of Engineers", 180, None, True),
    ("DOD", "Department of Defense", "NV", "Department of the Navy", "NV24", "Naval Sea Systems Command", 140, None, True),
    ("HS", "Department of Homeland Security", "HS", "Department of Homeland Security", "HSBD", "Customs and Border Protection", 130, 108000, False),
    ("TR", "Department of the Treasury", "TR", "Department of the Treasury", "TR93", "Internal Revenue Service", 120, 118000, False),
    ("HE", "Department of Health and Human Services", "HE", "Department of Health and Human Services", "HE36", "Food and Drug Administration", 100, 134000, False),
    ("AG", "Department of Agriculture", "AG", "Department of Agriculture", "AG11", "Forest Service", 110, 86000, False),
    ("CM", "Department of Commerce", "CM", "Department of Commerce", "CM54", "National Oceanic and Atmospheric Administration", 105, 128000, False),
    ("CM", "Department of Commerce", "CM", "Department of Commerce", "CM63", "U.S. Census Bureau", 95, 114000, False),
    ("DL", "Department of Labor", "DL", "Department of Labor", "DLSH", "Occupational Safety and Health Administration", 80, 119000, False),
]

_SERIES: list[tuple[str, str, str, str, str, float, str, float, float, float]] = [
    # (code, name, major_function, occ_cat, stem, ai_exp, ai_tier, job_zone, auto_pct, aug_pct)
    ("2210", "Information Technology Management", "Data, Math & Information Technology", "ADMINISTRATIVE", "TECHNOLOGY OCCUPATIONS", 0.58, "High AI Exposure", 4.0, 42.0, 58.0),
    ("0801", "General Engineering", "Engineering & Architecture", "PROFESSIONAL", "ENGINEERING OCCUPATIONS", 0.34, "Moderate AI Exposure", 4.0, 35.0, 65.0),
    ("1301", "General Physical Science", "Science & Research", "PROFESSIONAL", "SCIENCE OCCUPATIONS", 0.29, "Moderate AI Exposure", 5.0, 31.0, 69.0),
    ("0343", "Management and Program Analysis", "General Operations & Administration", "ADMINISTRATIVE", "ALL OTHER OCCUPATIONS", 0.49, "High AI Exposure", 4.0, 44.0, 56.0),
]

_STATES = ("MD", "VA", "CA", "WA", "TX", "DC")


def build_synthetic_analytics_db(out_path: Path) -> Path:
    """Create a deterministic synthetic analytics.duckdb at `out_path`."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".duckdb.tmp")
    if tmp_path.exists():
        tmp_path.unlink()

    con = duckdb.connect(str(tmp_path))

    # 1. Enrichment tables
    con.execute("""
        CREATE TABLE occupation_enrichment (
            occupational_series_code VARCHAR,
            eeoc_soc_code VARCHAR,
            match_precision VARCHAR,
            observed_ai_exposure DOUBLE,
            ai_exposure_tier VARCHAR,
            job_zone DOUBLE,
            top_essential_skills VARCHAR,
            top_software_skills VARCHAR,
            automation_share_pct DOUBLE,
            augmentation_share_pct DOUBLE
        )
    """)
    con.executemany(
        "INSERT INTO occupation_enrichment VALUES (?,?,?,?,?,?,?,?,?,?)",
        [
            (s[0], f"15-{s[0]}", "exact", s[5], s[6], s[7], "Critical Thinking; Data Analysis", "Python; SQL; Excel", s[8], s[9])
            for s in _SERIES
        ],
    )

    con.execute("""
        CREATE TABLE occupation_ai_tasks (
            occupational_series_code VARCHAR,
            eeoc_soc_code VARCHAR,
            task_rank INTEGER,
            task_statement VARCHAR,
            task_penetration_pct DOUBLE,
            automation_pct DOUBLE,
            augmentation_pct DOUBLE
        )
    """)
    con.executemany(
        "INSERT INTO occupation_ai_tasks VALUES (?,?,?,?,?,?,?)",
        [
            (s[0], f"15-{s[0]}", 1, f"Analyze operational datasets for {s[1]}", 32.5, s[8], s[9])
            for s in _SERIES
        ],
    )

    # 2. Atomic employment tables (all 14 months staged, plus employment_start & employment_latest)
    emp_schema = """
        period VARCHAR, department_code VARCHAR, department VARCHAR,
        agency_code VARCHAR, agency VARCHAR, sub_agency_code VARCHAR, sub_agency VARCHAR,
        major_function VARCHAR, occupational_series_code VARCHAR, occupational_series VARCHAR,
        occupational_category VARCHAR, stem_occupation_type VARCHAR, education_level_bracket VARCHAR,
        pay_plan_code VARCHAR, grade VARCHAR, seniority_tier VARCHAR, supervisory_tier VARCHAR,
        service_years DOUBLE, tenure_band VARCHAR, age_bracket VARCHAR, retirement_risk BOOLEAN,
        work_schedule_group VARCHAR, appointment_stability VARCHAR, bargaining_unit_status VARCHAR,
        duty_state VARCHAR, locality_pay_area VARCHAR, metro_area VARCHAR,
        annual_pay INTEGER, pay_redacted_by_opm BOOLEAN, veteran_indicator VARCHAR,
        observed_ai_exposure DOUBLE, ai_exposure_tier VARCHAR, job_zone DOUBLE,
        automation_share_pct DOUBLE, augmentation_share_pct DOUBLE, cnt INTEGER
    """
    con.execute(f"CREATE TABLE _emp_all ({emp_schema})")

    emp_rows: list[tuple[Any, ...]] = []
    for m_idx, period in enumerate(EMPLOYMENT_MONTHS):
        # Simulate slight net contraction after Sep 2025 DRP wave
        shrink = 0.0 if m_idx <= 1 else (0.12 if m_idx >= 2 else 0.0)
        for b_idx, (dc, dn, ac, an, sc, sn, base_hc, base_pay, redacted) in enumerate(_BUREAUS):
            if sc == "CM54":
                # Explicit NOAA schedule distribution: 80 Full-Time, 22 Part-Time, 3 Other (n<5 primary + Part-Time secondary)
                sched_plan = [("Full-Time", 80), ("Part-Time", 22), ("Other", 3)]
            else:
                target_n = max(20, int(round(base_hc * (1.0 - (shrink * (1.4 if dc == "TR" else 0.6))))))
                sched_plan = [("Full-Time", target_n - 8), ("Part-Time", 8)]

            person_idx = 0
            for sched, count in sched_plan:
                for _ in range(count):
                    s = _SERIES[person_idx % len(_SERIES)]
                    st = _STATES[(person_idx + b_idx) % len(_STATES)]
                    sup = "Manager / Supervisor" if person_idx % 6 == 0 else "Individual Contributor"
                    sen = "Senior (GS-14 / GS-15)" if person_idx % 5 == 0 else "Mid-Senior (GS-12 / GS-13)"
                    grade = "14" if person_idx % 5 == 0 else "12"
                    svc = float(2 + (person_idx % 22))
                    tband = "20+ yrs" if svc >= 20 else ("10-20 yrs" if svc >= 10 else ("5-10 yrs" if svc >= 5 else "1-3 yrs"))
                    age = "55-59" if svc >= 20 else "35-39"
                    ret_risk = svc >= 20
                    pay = None if redacted else int(base_pay + ((person_idx % 7) - 3) * 4500)
                    emp_rows.append((
                        period, dc, dn, ac, an, sc, sn,
                        s[2], s[0], s[1], s[3], s[4], "BACHELORS DEGREE" if person_idx % 2 == 0 else "MASTERS OR PROFESSIONAL DEGREE",
                        "GS", grade, sen, sup, svc, tband, age, ret_risk,
                        sched, "Permanent", "ELIGIBLE_IN_BU" if person_idx % 3 != 0 else "ELIGIBLE_NOT_IN_BU",
                        st, f"{st} Metro Area", f"{st} Metro",
                        pay, redacted, "Veteran" if person_idx % 4 == 0 else "Non-Veteran",
                        s[5], s[6], s[7], s[8], s[9], 1,
                    ))
                    person_idx += 1

    con.executemany(f"INSERT INTO _emp_all VALUES ({','.join(['?'] * 36)})", emp_rows)
    con.execute("CREATE TABLE employment_start AS SELECT * FROM _emp_all WHERE period = ?", [EMPLOYMENT_MONTHS[0]])
    con.execute("CREATE TABLE employment_latest AS SELECT * FROM _emp_all WHERE period = ?", [EMPLOYMENT_MONTHS[-1]])

    # 3. Separations & Accessions (13 months 202509-202609)
    con.execute("""
        CREATE TABLE separations (
            period VARCHAR, department_code VARCHAR, department VARCHAR,
            agency_code VARCHAR, agency VARCHAR, sub_agency_code VARCHAR, sub_agency VARCHAR,
            major_function VARCHAR, occupational_series_code VARCHAR, occupational_series VARCHAR,
            occupational_category VARCHAR, stem_occupation_type VARCHAR, education_level_bracket VARCHAR,
            pay_plan_code VARCHAR, grade VARCHAR, seniority_tier VARCHAR, supervisory_tier VARCHAR,
            service_years DOUBLE, tenure_band VARCHAR, age_bracket VARCHAR,
            work_schedule_group VARCHAR, appointment_stability VARCHAR,
            duty_state VARCHAR, locality_pay_area VARCHAR,
            annual_pay INTEGER, pay_redacted_by_opm BOOLEAN,
            separation_category_code VARCHAR, separation_category VARCHAR,
            drp_indicator VARCHAR, separation_bucket VARCHAR,
            observed_ai_exposure DOUBLE, ai_exposure_tier VARCHAR, job_zone DOUBLE, cnt INTEGER
        )
    """)
    con.execute("""
        CREATE TABLE accessions (
            period VARCHAR, department_code VARCHAR, department VARCHAR,
            agency_code VARCHAR, agency VARCHAR, sub_agency_code VARCHAR, sub_agency VARCHAR,
            major_function VARCHAR, occupational_series_code VARCHAR, occupational_series VARCHAR,
            occupational_category VARCHAR, stem_occupation_type VARCHAR, education_level_bracket VARCHAR,
            pay_plan_code VARCHAR, grade VARCHAR, seniority_tier VARCHAR, supervisory_tier VARCHAR,
            service_years DOUBLE, tenure_band VARCHAR, age_bracket VARCHAR,
            work_schedule_group VARCHAR, appointment_stability VARCHAR,
            duty_state VARCHAR, locality_pay_area VARCHAR,
            annual_pay INTEGER, pay_redacted_by_opm BOOLEAN,
            accession_category_code VARCHAR, accession_category VARCHAR,
            accession_bucket VARCHAR, pathways_group VARCHAR,
            observed_ai_exposure DOUBLE, ai_exposure_tier VARCHAR, job_zone DOUBLE, cnt INTEGER
        )
    """)

    sep_rows: list[tuple[Any, ...]] = []
    acc_rows: list[tuple[Any, ...]] = []
    for m_idx, period in enumerate(DYNAMICS_MONTHS):
        for b_idx, (dc, dn, ac, an, sc, sn, _base_hc, base_pay, redacted) in enumerate(_BUREAUS):
            s = _SERIES[b_idx % len(_SERIES)]
            pay = None if redacted else int(base_pay)
            # Core voluntary quits every month (2 per bureau)
            for q in range(2):
                sep_rows.append((
                    period, dc, dn, ac, an, sc, sn,
                    s[2], s[0], s[1], s[3], s[4], "BACHELORS DEGREE",
                    "GS", "12", "Mid-Senior (GS-12 / GS-13)", "Individual Contributor",
                    6.0, "5-10 yrs", "35-39", "Full-Time", "Permanent",
                    _STATES[q], f"{_STATES[q]} Metro Area",
                    pay, redacted, "SC", "Quit", "N", "Core Voluntary Quit",
                    s[5], s[6], s[7], 1,
                ))
            # DRP wave in 202509 (heavy in TR93, AG11, DOD) + 3 DRP exits in TR93 during 202607 (n<5 per-measure test!)
            drp_n = (14 if sc == "TR93" else 8 if dc in ("DOD", "AG", "DL") else 4) if period == "202509" else (3 if sc == "TR93" and period == "202607" else 0)
            for d_i in range(drp_n):
                sep_rows.append((
                    period, dc, dn, ac, an, sc, sn,
                    s[2], s[0], s[1], s[3], s[4], "MASTERS OR PROFESSIONAL DEGREE",
                    "GS", "14", "Senior (GS-14 / GS-15)", "Individual Contributor",
                    18.0, "10-20 yrs", "55-59", "Full-Time", "Permanent",
                    _STATES[d_i % len(_STATES)], "DC Metro Area",
                    None if redacted else int((base_pay or 100000) + 12000), redacted,
                    "SC", "Deferred Resignation", "Y", "Deferred Resignation (DRP)",
                    s[5], s[6], s[7], 1,
                ))
            # Accessions every month (2 per bureau; 4 in HSBD for growth)
            hire_n = 4 if sc == "HSBD" else 2
            for h_i in range(hire_n):
                acc_rows.append((
                    period, dc, dn, ac, an, sc, sn,
                    s[2], s[0], s[1], s[3], s[4], "BACHELORS DEGREE",
                    "GS", "11", "Mid-Level (GS-9 to GS-11)", "Individual Contributor",
                    1.0, "1-3 yrs", "25-29", "Full-Time", "Permanent",
                    _STATES[h_i % len(_STATES)], "DC Metro Area",
                    None if redacted else int((base_pay or 100000) - 8000), redacted,
                    "AC", "Competitive Service New Hire", "Competitive New Hire",
                    "INTERN" if h_i == 0 else None,
                    s[5], s[6], s[7], 1,
                ))

    con.executemany(f"INSERT INTO separations VALUES ({','.join(['?'] * 34)})", sep_rows)
    con.executemany(f"INSERT INTO accessions VALUES ({','.join(['?'] * 34)})", acc_rows)

    # 4. Pre-aggregated Cubes (matching build_db.py column set)
    con.execute("""
        CREATE TABLE cube_monthly_org AS
        WITH e AS (
            SELECT
                period, department_code, MAX(department) AS department,
                agency_code, MAX(agency) AS agency, sub_agency_code, MAX(sub_agency) AS sub_agency,
                SUM(cnt)::BIGINT AS headcount,
                0::BIGINT AS executives_hc,
                SUM(CASE WHEN supervisory_tier = 'Manager / Supervisor' THEN cnt ELSE 0 END)::BIGINT AS managers_hc,
                0::BIGINT AS team_leads_hc,
                SUM(CASE WHEN supervisory_tier = 'Individual Contributor' THEN cnt ELSE 0 END)::BIGINT AS ics_hc,
                SUM(CASE WHEN seniority_tier IN ('Executive (SES / Senior Level)', 'Senior (GS-14 / GS-15)') THEN cnt ELSE 0 END)::BIGINT AS senior_band_hc,
                SUM(CASE WHEN stem_occupation_type NOT IN ('ALL OTHER OCCUPATIONS', 'UNSPECIFIED') THEN cnt ELSE 0 END)::BIGINT AS stem_hc,
                SUM(CASE WHEN education_level_bracket IN ('MASTERS OR PROFESSIONAL DEGREE', 'DOCTORATE DEGREE') THEN cnt ELSE 0 END)::BIGINT AS adv_degree_hc,
                SUM(CASE WHEN retirement_risk THEN cnt ELSE 0 END)::BIGINT AS retirement_risk_hc,
                SUM(CASE WHEN appointment_stability = 'Permanent' THEN cnt ELSE 0 END)::BIGINT AS permanent_hc,
                0::BIGINT AS term_hc,
                SUM(CASE WHEN work_schedule_group = 'Full-Time' THEN cnt ELSE 0 END)::BIGINT AS full_time_hc,
                SUM(CASE WHEN bargaining_unit_status IN ('ELIGIBLE_IN_BU', 'ELIGIBLE_NOT_IN_BU') THEN cnt ELSE 0 END)::BIGINT AS union_eligible_hc,
                SUM(CASE WHEN bargaining_unit_status = 'ELIGIBLE_IN_BU' THEN cnt ELSE 0 END)::BIGINT AS union_covered_hc,
                SUM(CASE WHEN annual_pay IS NOT NULL THEN cnt ELSE 0 END)::BIGINT AS pay_reported_hc,
                SUM(CASE WHEN annual_pay IS NULL THEN cnt ELSE 0 END)::BIGINT AS pay_redacted_hc,
                SUM(COALESCE(annual_pay, 0)::DOUBLE * cnt) AS pay_sum,
                QUANTILE_CONT(annual_pay, 0.5) FILTER (WHERE annual_pay IS NOT NULL) AS pay_median,
                QUANTILE_CONT(annual_pay, 0.25) FILTER (WHERE annual_pay IS NOT NULL) AS pay_p25,
                QUANTILE_CONT(annual_pay, 0.75) FILTER (WHERE annual_pay IS NOT NULL) AS pay_p75,
                QUANTILE_CONT(annual_pay, 0.90) FILTER (WHERE annual_pay IS NOT NULL) AS pay_p90,
                QUANTILE_CONT(annual_pay, 0.5) FILTER (WHERE annual_pay IS NOT NULL AND supervisory_tier = 'Manager / Supervisor') AS sup_pay_median,
                QUANTILE_CONT(annual_pay, 0.5) FILTER (WHERE annual_pay IS NOT NULL AND supervisory_tier = 'Individual Contributor') AS ic_pay_median,
                SUM(service_years * cnt) AS tenure_sum, SUM(cnt)::BIGINT AS tenure_n,
                SUM(job_zone * cnt) AS job_zone_sum, SUM(cnt)::BIGINT AS job_zone_n,
                SUM(observed_ai_exposure * cnt) AS ai_exposure_sum, SUM(cnt)::BIGINT AS ai_exposure_n,
                SUM(CASE WHEN ai_exposure_tier = 'High AI Exposure' THEN cnt ELSE 0 END)::BIGINT AS high_ai_hc,
                SUM(automation_share_pct * cnt) AS auto_share_sum, SUM(cnt)::BIGINT AS auto_share_n,
                SUM(augmentation_share_pct * cnt) AS aug_share_sum, SUM(cnt)::BIGINT AS aug_share_n
            FROM _emp_all GROUP BY 1,2,4,6
        ),
        h AS (
            SELECT period, department_code, agency_code, sub_agency_code,
                   SUM(cnt)::BIGINT AS hires_total,
                   SUM(cnt)::BIGINT AS hires_competitive,
                   0::BIGINT AS hires_excepted, 0::BIGINT AS hires_executive, 0::BIGINT AS hires_transfer_in,
                   SUM(CASE WHEN pathways_group IS NOT NULL THEN cnt ELSE 0 END)::BIGINT AS hires_pathways,
                   SUM(CASE WHEN ai_exposure_tier = 'High AI Exposure' THEN cnt ELSE 0 END)::BIGINT AS hires_high_ai
            FROM accessions GROUP BY 1,2,3,4
        ),
        s AS (
            SELECT period, department_code, agency_code, sub_agency_code,
                   SUM(cnt)::BIGINT AS seps_total,
                   SUM(CASE WHEN separation_bucket = 'Core Voluntary Quit' THEN cnt ELSE 0 END)::BIGINT AS seps_core_vol_quit,
                   SUM(CASE WHEN drp_indicator = 'Y' THEN cnt ELSE 0 END)::BIGINT AS seps_drp,
                   SUM(CASE WHEN drp_indicator = 'Y' THEN cnt ELSE 0 END)::BIGINT AS seps_drp_quit,
                   0::BIGINT AS seps_drp_retire,
                   0::BIGINT AS seps_core_retirement,
                   0::BIGINT AS seps_involuntary_rif,
                   0::BIGINT AS seps_transfer_out,
                   0::BIGINT AS seps_other,
                   SUM(CASE WHEN stem_occupation_type NOT IN ('ALL OTHER OCCUPATIONS', 'UNSPECIFIED') THEN cnt ELSE 0 END)::BIGINT AS seps_stem,
                   SUM(CASE WHEN seniority_tier IN ('Executive (SES / Senior Level)', 'Senior (GS-14 / GS-15)') THEN cnt ELSE 0 END)::BIGINT AS seps_senior_band,
                   SUM(CASE WHEN ai_exposure_tier = 'High AI Exposure' THEN cnt ELSE 0 END)::BIGINT AS seps_high_ai
            FROM separations GROUP BY 1,2,3,4
        )
        SELECT
            e.*,
            CASE WHEN e.managers_hc > 0 THEN e.ics_hc::DOUBLE / e.managers_hc ELSE NULL END AS span_of_control,
            e.tenure_sum / NULLIF(e.tenure_n, 0) AS avg_tenure,
            e.job_zone_sum / NULLIF(e.job_zone_n, 0) AS avg_job_zone,
            e.ai_exposure_sum / NULLIF(e.ai_exposure_n, 0) AS avg_ai_exposure,
            e.auto_share_sum / NULLIF(e.auto_share_n, 0) AS avg_automation_pct,
            e.aug_share_sum / NULLIF(e.aug_share_n, 0) AS avg_augmentation_pct,
            COALESCE(h.hires_total, 0)::BIGINT AS hires_total,
            COALESCE(h.hires_competitive, 0)::BIGINT AS hires_competitive,
            COALESCE(h.hires_excepted, 0)::BIGINT AS hires_excepted,
            COALESCE(h.hires_executive, 0)::BIGINT AS hires_executive,
            COALESCE(h.hires_transfer_in, 0)::BIGINT AS hires_transfer_in,
            COALESCE(h.hires_pathways, 0)::BIGINT AS hires_pathways,
            COALESCE(h.hires_high_ai, 0)::BIGINT AS hires_high_ai,
            COALESCE(s.seps_total, 0)::BIGINT AS seps_total,
            COALESCE(s.seps_core_vol_quit, 0)::BIGINT AS seps_core_vol_quit,
            COALESCE(s.seps_drp, 0)::BIGINT AS seps_drp,
            COALESCE(s.seps_drp_quit, 0)::BIGINT AS seps_drp_quit,
            COALESCE(s.seps_drp_retire, 0)::BIGINT AS seps_drp_retire,
            COALESCE(s.seps_core_retirement, 0)::BIGINT AS seps_core_retirement,
            COALESCE(s.seps_involuntary_rif, 0)::BIGINT AS seps_involuntary_rif,
            COALESCE(s.seps_transfer_out, 0)::BIGINT AS seps_transfer_out,
            COALESCE(s.seps_other, 0)::BIGINT AS seps_other,
            COALESCE(s.seps_stem, 0)::BIGINT AS seps_stem,
            COALESCE(s.seps_senior_band, 0)::BIGINT AS seps_senior_band,
            COALESCE(s.seps_high_ai, 0)::BIGINT AS seps_high_ai
        FROM e
        LEFT JOIN h USING (period, department_code, agency_code, sub_agency_code)
        LEFT JOIN s USING (period, department_code, agency_code, sub_agency_code)
    """)

    con.execute("""
        CREATE TABLE cube_monthly_org_function AS
        WITH e AS (
            SELECT
                period, department_code, MAX(department) AS department,
                agency_code, MAX(agency) AS agency, sub_agency_code, MAX(sub_agency) AS sub_agency,
                major_function,
                SUM(cnt)::BIGINT AS headcount,
                SUM(CASE WHEN supervisory_tier = 'Manager / Supervisor' THEN cnt ELSE 0 END)::BIGINT AS managers_hc,
                SUM(CASE WHEN supervisory_tier = 'Individual Contributor' THEN cnt ELSE 0 END)::BIGINT AS ics_hc,
                SUM(CASE WHEN seniority_tier IN ('Executive (SES / Senior Level)', 'Senior (GS-14 / GS-15)') THEN cnt ELSE 0 END)::BIGINT AS senior_band_hc,
                SUM(CASE WHEN stem_occupation_type NOT IN ('ALL OTHER OCCUPATIONS', 'UNSPECIFIED') THEN cnt ELSE 0 END)::BIGINT AS stem_hc,
                SUM(CASE WHEN retirement_risk THEN cnt ELSE 0 END)::BIGINT AS retirement_risk_hc,
                SUM(CASE WHEN appointment_stability = 'Permanent' THEN cnt ELSE 0 END)::BIGINT AS permanent_hc,
                SUM(CASE WHEN annual_pay IS NOT NULL THEN cnt ELSE 0 END)::BIGINT AS pay_reported_hc,
                SUM(COALESCE(annual_pay, 0)::DOUBLE * cnt) AS pay_sum,
                QUANTILE_CONT(annual_pay, 0.5) FILTER (WHERE annual_pay IS NOT NULL) AS pay_median,
                SUM(service_years * cnt) AS tenure_sum, SUM(cnt)::BIGINT AS tenure_n,
                SUM(job_zone * cnt) AS job_zone_sum, SUM(cnt)::BIGINT AS job_zone_n,
                SUM(observed_ai_exposure * cnt) AS ai_exposure_sum, SUM(cnt)::BIGINT AS ai_exposure_n,
                SUM(CASE WHEN ai_exposure_tier = 'High AI Exposure' THEN cnt ELSE 0 END)::BIGINT AS high_ai_hc
            FROM _emp_all GROUP BY 1,2,4,6,8
        ),
        h AS (
            SELECT period, department_code, agency_code, sub_agency_code, major_function,
                   SUM(cnt)::BIGINT AS hires_total,
                   SUM(CASE WHEN pathways_group IS NOT NULL THEN cnt ELSE 0 END)::BIGINT AS hires_pathways
            FROM accessions GROUP BY 1,2,3,4,5
        ),
        s AS (
            SELECT period, department_code, agency_code, sub_agency_code, major_function,
                   SUM(cnt)::BIGINT AS seps_total,
                   SUM(CASE WHEN separation_bucket = 'Core Voluntary Quit' THEN cnt ELSE 0 END)::BIGINT AS seps_core_vol_quit,
                   SUM(CASE WHEN drp_indicator = 'Y' THEN cnt ELSE 0 END)::BIGINT AS seps_drp,
                   0::BIGINT AS seps_core_retirement,
                   0::BIGINT AS seps_involuntary_rif,
                   0::BIGINT AS seps_transfer_out
            FROM separations GROUP BY 1,2,3,4,5
        )
        SELECT
            e.*,
            CASE WHEN e.managers_hc > 0 THEN e.ics_hc::DOUBLE / e.managers_hc ELSE NULL END AS span_of_control,
            COALESCE(h.hires_total, 0)::BIGINT AS hires_total,
            COALESCE(h.hires_pathways, 0)::BIGINT AS hires_pathways,
            COALESCE(s.seps_total, 0)::BIGINT AS seps_total,
            COALESCE(s.seps_core_vol_quit, 0)::BIGINT AS seps_core_vol_quit,
            COALESCE(s.seps_drp, 0)::BIGINT AS seps_drp,
            COALESCE(s.seps_core_retirement, 0)::BIGINT AS seps_core_retirement,
            COALESCE(s.seps_involuntary_rif, 0)::BIGINT AS seps_involuntary_rif,
            COALESCE(s.seps_transfer_out, 0)::BIGINT AS seps_transfer_out
        FROM e
        LEFT JOIN h USING (period, department_code, agency_code, sub_agency_code, major_function)
        LEFT JOIN s USING (period, department_code, agency_code, sub_agency_code, major_function)
    """)

    # cube_monthly_cuts driven directly by registry MONTHLY_CUT_DIMENSIONS
    cut_unions = []
    for dim in MONTHLY_CUT_DIMENSIONS:
        col = dim.column
        cut_unions.append(f"""
            SELECT
                COALESCE(e.period, h.period, s.period) AS period,
                COALESCE(e.department_code, h.department_code, s.department_code) AS department_code,
                COALESCE(e.agency_code, h.agency_code, s.agency_code) AS agency_code,
                COALESCE(e.sub_agency_code, h.sub_agency_code, s.sub_agency_code) AS sub_agency_code,
                '{dim.id}' AS cut_type,
                COALESCE(e.cut_value, h.cut_value, s.cut_value) AS cut_value,
                COALESCE(e.headcount, 0)::BIGINT AS headcount,
                COALESCE(e.pay_reported_hc, 0)::BIGINT AS pay_reported_hc,
                COALESCE(e.pay_sum, 0.0)::DOUBLE AS pay_sum,
                COALESCE(h.hires_total, 0)::BIGINT AS hires_total,
                COALESCE(s.seps_total, 0)::BIGINT AS seps_total,
                COALESCE(s.seps_core_vol_quit, 0)::BIGINT AS seps_core_vol_quit,
                COALESCE(s.seps_drp, 0)::BIGINT AS seps_drp
            FROM (
                SELECT period, department_code, agency_code, sub_agency_code,
                       CAST({col} AS VARCHAR) AS cut_value,
                       SUM(cnt)::BIGINT AS headcount,
                       SUM(CASE WHEN annual_pay IS NOT NULL THEN cnt ELSE 0 END)::BIGINT AS pay_reported_hc,
                       SUM(COALESCE(annual_pay, 0)::DOUBLE * cnt) AS pay_sum
                FROM _emp_all GROUP BY 1,2,3,4,5
            ) e
            FULL OUTER JOIN (
                SELECT period, department_code, agency_code, sub_agency_code,
                       CAST({col} AS VARCHAR) AS cut_value,
                       SUM(cnt)::BIGINT AS hires_total
                FROM accessions GROUP BY 1,2,3,4,5
            ) h USING (period, department_code, agency_code, sub_agency_code, cut_value)
            FULL OUTER JOIN (
                SELECT period, department_code, agency_code, sub_agency_code,
                       CAST({col} AS VARCHAR) AS cut_value,
                       SUM(cnt)::BIGINT AS seps_total,
                       SUM(CASE WHEN separation_bucket = 'Core Voluntary Quit' THEN cnt ELSE 0 END)::BIGINT AS seps_core_vol_quit,
                       SUM(CASE WHEN drp_indicator = 'Y' THEN cnt ELSE 0 END)::BIGINT AS seps_drp
                FROM separations GROUP BY 1,2,3,4,5
            ) s USING (period, department_code, agency_code, sub_agency_code, cut_value)
        """)
    con.execute("CREATE TABLE cube_monthly_cuts AS " + " UNION ALL ".join(cut_unions))

    con.execute("""
        CREATE TABLE cube_snapshot_cuts AS
        SELECT
            period, department_code, MAX(department) AS department,
            agency_code, MAX(agency) AS agency, sub_agency_code, MAX(sub_agency) AS sub_agency,
            major_function, seniority_tier, tenure_band, stem_occupation_type,
            supervisory_tier, education_level_bracket, age_bracket, work_schedule_group,
            appointment_stability, occupational_category, bargaining_unit_status,
            SUM(cnt)::BIGINT AS headcount,
            SUM(CASE WHEN annual_pay IS NOT NULL THEN cnt ELSE 0 END)::BIGINT AS pay_reported_hc,
            SUM(COALESCE(annual_pay, 0)::DOUBLE * cnt) AS pay_sum,
            QUANTILE_CONT(annual_pay, 0.5) FILTER (WHERE annual_pay IS NOT NULL) AS pay_median,
            SUM(service_years * cnt) AS tenure_sum, SUM(cnt)::BIGINT AS tenure_n,
            SUM(observed_ai_exposure * cnt) AS ai_exposure_sum, SUM(cnt)::BIGINT AS ai_exposure_n,
            SUM(job_zone * cnt) AS job_zone_sum, SUM(cnt)::BIGINT AS job_zone_n
        FROM (SELECT * FROM employment_start UNION ALL SELECT * FROM employment_latest)
        GROUP BY 1,2,4,6,8,9,10,11,12,13,14,15,16,17,18
    """)

    con.execute("""
        CREATE TABLE cube_geo_locality AS
        SELECT
            department_code, MAX(department) AS department, agency_code, MAX(agency) AS agency,
            sub_agency_code, MAX(sub_agency) AS sub_agency, duty_state, locality_pay_area,
            SUM(cnt)::BIGINT AS headcount,
            SUM(CASE WHEN annual_pay IS NOT NULL THEN cnt ELSE 0 END)::BIGINT AS pay_reported_hc,
            SUM(COALESCE(annual_pay, 0)::DOUBLE * cnt) AS pay_sum,
            QUANTILE_CONT(annual_pay, 0.5) FILTER (WHERE annual_pay IS NOT NULL) AS pay_median,
            0::BIGINT AS hires_13m, 0::BIGINT AS seps_13m, 0::BIGINT AS drp_13m
        FROM employment_latest GROUP BY 1,3,5,7,8
    """)

    con.execute("""
        CREATE TABLE cube_subfunction_skills AS
        SELECT
            e.department_code, MAX(e.department) AS department, e.agency_code, MAX(e.agency) AS agency,
            e.sub_agency_code, MAX(e.sub_agency) AS sub_agency, e.major_function,
            e.occupational_series_code, MAX(e.occupational_series) AS occupational_series,
            SUM(e.cnt)::BIGINT AS hc_start, SUM(e.cnt)::BIGINT AS hc_end,
            SUM(CASE WHEN e.annual_pay IS NOT NULL THEN e.cnt ELSE 0 END)::BIGINT AS pay_reported_hc,
            SUM(COALESCE(e.annual_pay, 0)::DOUBLE * e.cnt) AS pay_sum,
            QUANTILE_CONT(e.annual_pay, 0.5) FILTER (WHERE e.annual_pay IS NOT NULL) AS pay_median,
            2::BIGINT AS hires_13m, 4::BIGINT AS seps_13m, 2::BIGINT AS core_quits_13m, 1::BIGINT AS drp_13m,
            MAX(en.eeoc_soc_code) AS eeoc_soc_code, MAX(en.match_precision) AS match_precision,
            MAX(en.observed_ai_exposure) AS observed_ai_exposure, MAX(en.ai_exposure_tier) AS ai_exposure_tier,
            MAX(en.automation_share_pct) AS automation_share_pct, MAX(en.augmentation_share_pct) AS augmentation_share_pct,
            MAX(en.job_zone) AS job_zone, MAX(en.top_essential_skills) AS top_essential_skills,
            MAX(en.top_software_skills) AS top_software_skills
        FROM employment_latest e
        LEFT JOIN occupation_enrichment en USING (occupational_series_code)
        GROUP BY 1,3,5,7,8
    """)

    # 5. Orgs & FEVS tables
    con.execute("""
        CREATE TABLE orgs AS
        SELECT DISTINCT department_code, department, agency_code, agency, sub_agency_code, sub_agency,
               sub_agency_code AS fevs_level1
        FROM employment_latest
    """)

    con.execute("""
        CREATE TABLE fevs_subagency (
            department_code VARCHAR, department VARCHAR, agency_code VARCHAR, agency VARCHAR,
            sub_agency_code VARCHAR, sub_agency VARCHAR, fevs_match_level VARCHAR, fevs_source_code VARCHAR,
            fevs_respondents BIGINT, weighted_n DOUBLE,
            eei_overall DOUBLE, eei_leaders_lead DOUBLE, eei_supervisors DOUBLE, eei_intrinsic_work DOUBLE,
            global_satisfaction DOUBLE, pay_satisfaction DOUBLE, org_recommend DOUBLE,
            performance_confidence DOUBLE, innovation_climate DOUBLE, autonomy DOUBLE,
            workload_reasonable DOUBLE, work_life_support DOUBLE, learning_development DOUBLE,
            intent_to_leave_pct DOUBLE, intent_leave_gov_pct DOUBLE, intent_transfer_pct DOUBLE,
            eei_delta_22_24 DOUBLE, leaders_delta_22_24 DOUBLE, workload_delta_22_24 DOUBLE, intent_delta_22_24 DOUBLE
        )
    """)
    con.executemany(
        f"INSERT INTO fevs_subagency VALUES ({','.join(['?'] * 30)})",
        [
            (
                dc, dn, ac, an, sc, sn, "sub_agency", sc,
                250 + idx * 30, 500.0 + idx * 50,
                70.0 + idx * 1.1, 61.0 + idx * 1.0, 81.0 + idx * 0.5, 69.0 + idx * 0.8,
                66.0 + idx * 0.7, 58.0 + idx * 1.2, 65.0 + idx * 0.9,
                72.0 + idx * 0.6, 62.0 + idx * 0.8, 68.0 + idx * 0.7,
                60.0 + idx * 0.9, 71.0 + idx * 0.5, 64.0 + idx * 0.7,
                28.0 - idx * 0.6, 12.0 - idx * 0.3, 16.0 - idx * 0.3,
                1.8, 1.4, 0.9, -1.2,
            )
            for idx, (dc, dn, ac, an, sc, sn, *_rest) in enumerate(_BUREAUS)
        ],
    )

    con.execute("""
        CREATE TABLE fevs_history_department (
            survey_year INTEGER, department_code VARCHAR, fevs_respondents BIGINT, weighted_n DOUBLE,
            eei_intrinsic_work DOUBLE, eei_leaders_lead DOUBLE, eei_supervisors DOUBLE, eei_overall DOUBLE,
            global_satisfaction DOUBLE, pay_satisfaction DOUBLE, org_recommend DOUBLE,
            performance_confidence DOUBLE, innovation_climate DOUBLE, autonomy DOUBLE,
            workload_reasonable DOUBLE, work_life_support DOUBLE, learning_development DOUBLE,
            intent_to_leave_pct DOUBLE, intent_leave_gov_pct DOUBLE, intent_transfer_pct DOUBLE
        )
    """)
    hist_rows = []
    for yr_idx, yr in enumerate((2022, 2023, 2024)):
        for d_idx, dc in enumerate(("DOD", "HS", "TR", "HE", "AG", "CM", "DL")):
            hist_rows.append((
                yr, dc, 1200 + d_idx * 100, 2500.0,
                68.0 + yr_idx, 59.0 + yr_idx, 80.0 + yr_idx * 0.5, 69.0 + yr_idx * 0.8 + d_idx * 0.4,
                65.0 + yr_idx, 57.0 + yr_idx, 64.0 + yr_idx, 71.0 + yr_idx, 61.0 + yr_idx,
                67.0 + yr_idx, 59.0 + yr_idx, 70.0 + yr_idx, 63.0 + yr_idx,
                29.0 - yr_idx * 0.5, 13.0 - yr_idx * 0.2, 16.0 - yr_idx * 0.3,
            ))
    con.executemany(f"INSERT INTO fevs_history_department VALUES ({','.join(['?'] * 20)})", hist_rows)

    # 6. Proof ledger tables (so proof/gate.py's live double-count checks run for real in CI)
    from ..proof import stamp
    from ..proof.count import shorten
    from ..proof.tables import Report

    con.execute("CREATE SCHEMA IF NOT EXISTS proof")
    con.execute("""
        CREATE TABLE proof.staff AS
        SELECT
            period AS p, department_code AS d, agency_code AS a, sub_agency_code AS o,
            major_function AS work, occupational_series_code AS s,
            seniority_tier AS band, supervisory_tier AS role, tenure_band AS service,
            stem_occupation_type AS stem, education_level_bracket AS degree, age_bracket AS age,
            work_schedule_group AS hours, appointment_stability AS lasting,
            occupational_category AS category, duty_state AS state, locality_pay_area AS place,
            bargaining_unit_status AS member, SUM(cnt)::INT AS n
        FROM _emp_all
        GROUP BY ALL ORDER BY p, d, o
    """)
    con.execute("""
        CREATE TABLE proof.gone AS
        SELECT
            period AS p, department_code AS d, agency_code AS a, sub_agency_code AS o,
            major_function AS work, occupational_series_code AS s,
            seniority_tier AS band, supervisory_tier AS role, tenure_band AS service,
            stem_occupation_type AS stem, education_level_bracket AS degree, age_bracket AS age,
            work_schedule_group AS hours, appointment_stability AS lasting,
            occupational_category AS category, duty_state AS state, locality_pay_area AS place,
            CASE separation_category_code
                WHEN 'SC' THEN 'quit'
                WHEN 'SD' THEN 'retired'
                WHEN 'SE' THEN 'retired'
                WHEN 'SG' THEN 'retired'
                WHEN 'SH' THEN 'laid off'
                WHEN 'SJ' THEN 'let go'
                WHEN 'SA' THEN 'transferred'
                WHEN 'SB' THEN 'transferred'
                ELSE 'other'
            END AS how,
            separation_category_code AS code,
            (drp_indicator = 'Y') AS deferred,
            SUM(cnt)::INT AS n
        FROM separations
        GROUP BY ALL ORDER BY p, d, o
    """)
    con.execute("""
        CREATE TABLE proof.joined AS
        SELECT
            period AS p, department_code AS d, agency_code AS a, sub_agency_code AS o,
            major_function AS work, occupational_series_code AS s,
            seniority_tier AS band, supervisory_tier AS role, tenure_band AS service,
            stem_occupation_type AS stem, education_level_bracket AS degree, age_bracket AS age,
            work_schedule_group AS hours, appointment_stability AS lasting,
            occupational_category AS category, duty_state AS state, locality_pay_area AS place,
            CASE accession_category_code
                WHEN 'AC' THEN 'competitive'
                WHEN 'AD' THEN 'excepted'
                WHEN 'AE' THEN 'executive'
                WHEN 'AA' THEN 'transferred'
                WHEN 'AB' THEN 'transferred'
                ELSE 'other'
            END AS how,
            accession_category_code AS code,
            (pathways_group IS NOT NULL) AS pathways,
            pathways_group AS program,
            SUM(cnt)::INT AS n
        FROM accessions
        GROUP BY ALL ORDER BY p, d, o
    """)
    con.execute("""
        CREATE TABLE proof.names AS
        SELECT sub_agency_code AS o, any_value(department_code) AS d, any_value(agency_code) AS a,
               arg_max(sub_agency, period) AS o_name, arg_max(department, period) AS d_name, arg_max(agency, period) AS a_name
        FROM _emp_all GROUP BY sub_agency_code
    """)
    con.execute("""
        CREATE TABLE proof.labels AS
        SELECT DISTINCT kind, code, name FROM (
            SELECT unnest(['d', 'a', 'o']) AS kind,
                   unnest([department_code, agency_code, sub_agency_code]) AS code,
                   unnest([department, agency, sub_agency]) AS name
            FROM (SELECT DISTINCT department_code, agency_code, sub_agency_code, department, agency, sub_agency FROM _emp_all)
        )
    """)
    con.execute("""
        CREATE TABLE proof.jobs AS
        SELECT DISTINCT occupational_series_code AS s, occupational_series AS name FROM _emp_all
    """)
    shorten(con)

    # 7. Whitelisted Views + Build Provenance
    con.execute("DROP TABLE _emp_all")
    con.execute("CREATE VIEW v_emp_latest AS SELECT * FROM employment_latest")
    con.execute("CREATE VIEW v_emp_start AS SELECT * FROM employment_start")
    con.execute("CREATE VIEW v_separations AS SELECT * FROM separations")
    con.execute("CREATE VIEW v_accessions AS SELECT * FROM accessions")
    con.execute("CREATE VIEW v_cube_monthly_org AS SELECT * FROM cube_monthly_org")
    con.execute("CREATE VIEW v_cube_monthly_org_function AS SELECT * FROM cube_monthly_org_function")
    con.execute("CREATE VIEW v_cube_monthly_cuts AS SELECT * FROM cube_monthly_cuts")
    con.execute("CREATE VIEW v_cube_snapshot_cuts AS SELECT * FROM cube_snapshot_cuts")
    con.execute("CREATE VIEW v_fevs_subagency AS SELECT * FROM fevs_subagency")
    con.execute("CREATE VIEW v_fevs_history AS SELECT * FROM fevs_history_department")
    con.execute("CREATE VIEW v_skills_ai AS SELECT * FROM cube_subfunction_skills")
    con.execute("CREATE VIEW v_ai_tasks AS SELECT * FROM occupation_ai_tasks")

    hc_start = int(con.execute("SELECT SUM(cnt) FROM employment_start").fetchone()[0])
    hc_end = int(con.execute("SELECT SUM(cnt) FROM employment_latest").fetchone()[0])
    n_accs = int(con.execute("SELECT SUM(cnt) FROM accessions").fetchone()[0])
    n_seps = int(con.execute("SELECT SUM(cnt) FROM separations").fetchone()[0])
    n_sub = int(con.execute("SELECT COUNT(*) FROM fevs_subagency WHERE fevs_match_level='sub_agency'").fetchone()[0])

    con.execute("""
        CREATE TABLE analytics_build_info (
            built_at_utc VARCHAR, departments VARCHAR, period_start VARCHAR, period_end VARCHAR,
            employees_start BIGINT, employees_latest BIGINT, accessions_13m BIGINT, separations_13m BIGINT,
            fevs_2024_respondents BIGINT, fevs_matched_subagencies BIGINT,
            fevs_2022_2024_respondents BIGINT, ai_task_profiles BIGINT
        )
    """)
    con.execute(
        "INSERT INTO analytics_build_info VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        [
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "DOD,HS,TR,HE,AG,CM,DL",
            EMPLOYMENT_MONTHS[0],
            EMPLOYMENT_MONTHS[-1],
            hc_start,
            hc_end,
            n_accs,
            n_seps,
            3000,
            n_sub,
            9000,
            len(_SERIES),
        ],
    )
    stamp.seal(
        con,
        Report(
            cells=1,
            faults=[],
            seconds=0.0,
            uncovered=[],
            files=[],
            made_up=True,
        ),
    )
    con.close()
    tmp_path.replace(out_path)
    return out_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build deterministic synthetic analytics.duckdb for CI")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    path = build_synthetic_analytics_db(args.out)
    print(f"wrote synthetic analytics DB: {path} ({path.stat().st_size / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
