"""CI-ready end-to-end web, RBAC, suppression, and adversarial SQL suite on synthetic analytics.duckdb.

Runs without real OPM data so GitHub Actions exercises web_server.py, chat.py,
engine.py, governance.py, storage.py, and privacy controls on every push.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from starlette.testclient import TestClient

from people_mcp.analytics.synthetic_db import build_synthetic_analytics_db
from people_mcp.analytics.web_server import create_app
from people_mcp.audit import verify_chain


@pytest.fixture(scope="module")
def synthetic_app_bundle(tmp_path_factory: pytest.TempPathFactory):
    root = tmp_path_factory.mktemp("synthetic_analytics_ci")
    db_path = build_synthetic_analytics_db(root / "analytics.duckdb")
    state_db = root / "state.sqlite"
    audit_log = root / "audit.jsonl"
    return db_path, state_db, audit_log


@pytest.fixture()
def client(synthetic_app_bundle, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_path, state_db, audit_log = synthetic_app_bundle
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("PEOPLE_ANALYTICS_PUBLIC_MODE", "1")
    monkeypatch.setenv("PEOPLE_ANALYTICS_MADE_UP", "1")
    app = create_app(db_path=db_path, state_db_path=state_db, audit_path=audit_log)
    return TestClient(app)


def test_ci_health_roles_catalog_and_index(client: TestClient) -> None:
    assert client.get("/").status_code == 200
    h = client.get("/api/health")
    assert h.status_code == 200
    body = h.json()
    assert body["status"] == "ok" and body["db_ready"] is True
    assert set(body["departments"]) == {"DOD", "HS", "TR", "HE", "AG", "CM", "DL"}

    roles = client.get("/api/roles").json()["roles"]
    assert {r["id"] for r in roles} == {"enterprise_analyst", "census_hrbp", "noaa_manager"}

    cat = client.get("/api/catalog").json()
    assert len(cat["prompt_library"]) >= 5


def test_ci_chat_local_flow_followup_visualize_and_csv(client: TestClient) -> None:
    r1 = client.post(
        "/api/chat",
        json={
            "role_id": "enterprise_analyst",
            "message": "How did headcount change across departments?",
            "filters": {"window": "13m"},
        },
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["session_id"]
    assert d1["answer_markdown"]
    assert not d1["access_denied"]

    # Follow-up using lowercase 'it' must NOT hijack to Data, Math & IT
    r2 = client.post(
        "/api/chat",
        json={
            "role_id": "enterprise_analyst",
            "session_id": d1["session_id"],
            "message": "How does it compare to voluntary quits?",
            "filters": {"window": "13m"},
            "history": [
                {"role": "user", "content": "How did headcount change across departments?"},
                {"role": "assistant", "content": d1["answer_markdown"]},
            ],
        },
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert "Data, Math & Information Technology" not in d2["answer_markdown"]

    # Regression: 'age' inside 'percentage' must never hijack headcount routing to age_bracket
    r_pct = client.post(
        "/api/chat",
        json={
            "role_id": "enterprise_analyst",
            "message": "Which department had the steepest percentage headcount drop?",
            "filters": {"window": "13m"},
        },
    )
    assert r_pct.status_code == 200
    d_pct = r_pct.json()
    assert "age bracket" not in d_pct["answer_markdown"].lower()
    assert "Treasury" in d_pct["answer_markdown"]

    # CSV export works on governed visual_context
    vc = d1.get("visual_context") or (d1["visuals"][0]["query_spec"] if d1["visuals"] else None)
    assert vc is not None
    csv_r = client.post("/api/export-csv", json={"visual_context": vc, "role_id": "enterprise_analyst"})
    assert csv_r.status_code == 200
    assert "Treasury" in csv_r.text or "Defense" in csv_r.text


@pytest.mark.parametrize(
    "name,sql,role_id",
    [
        (
            "person_salary_subquery",
            "SELECT occupational_series, annual_pay, (SELECT SUM(cnt) FROM v_emp_active)::BIGINT AS headcount FROM v_emp_active",
            "enterprise_analyst",
        ),
        (
            "window_fn_row_leak",
            "SELECT duty_state, age_bracket, SUM(cnt) OVER () AS headcount FROM v_emp_active",
            "noaa_manager",
        ),
        (
            "max_salary_leak",
            "SELECT sub_agency_code, SUM(cnt)::BIGINT AS headcount, MAX(annual_pay) AS top_pay FROM v_emp_active GROUP BY 1",
            "enterprise_analyst",
        ),
        (
            "string_agg_salary_leak",
            "SELECT sub_agency_code, SUM(cnt)::BIGINT AS headcount, STRING_AGG(CAST(annual_pay AS VARCHAR), ',') AS pays FROM v_emp_active GROUP BY 1",
            "enterprise_analyst",
        ),
        (
            "cube_bypass",
            "SELECT * FROM cube_monthly_org LIMIT 10",
            "enterprise_analyst",
        ),
        (
            "file_read_exfil",
            "SELECT * FROM read_text('/etc/hosts')",
            "enterprise_analyst",
        ),
    ],
)
def test_ci_adversarial_sql_attacks_blocked(client: TestClient, name: str, sql: str, role_id: str) -> None:
    r = client.post(
        "/api/export-csv",
        json={"visual_context": {"tool": "run_governed_sql", "args": {"sql": sql}}, "role_id": role_id},
    )
    assert r.status_code in (400, 403, 422), f"{name} was not blocked: HTTP {r.status_code} {r.text[:200]}"


def test_ci_rbac_pay_refusal_malformed_roles_and_pin_fail_closed(client: TestClient) -> None:
    # Malformed / unknown roles fail closed (never fall back to enterprise_analyst)
    for bad_role in ("", "superadmin", False, 0):
        r = client.post("/api/chat", json={"message": "Total headcount?", "role_id": bad_role})
        assert r.status_code in (400, 403)

    # NOAA manager refused direct pay CSV
    pay_csv = client.post(
        "/api/export-csv",
        json={"visual_context": {"tool": "pay_analysis", "args": {"cut_by": "sub_agency"}}, "role_id": "noaa_manager"},
    )
    assert pay_csv.status_code == 403

    # NOAA manager refused cross-org Census query
    cross = client.post(
        "/api/export-csv",
        json={
            "visual_context": {"tool": "workforce_summary", "args": {"sub_agencies": ["CM63"], "window": "13m"}},
            "role_id": "noaa_manager",
        },
    )
    assert cross.status_code == 403

    # Pin an Enterprise pay visual, then switch to NOAA Manager -> pin MUST refresh fail-closed
    pin_r = client.post(
        "/api/pins",
        json={
            "role_id": "enterprise_analyst",
            "title": "Department Pay",
            "visual": {
                "kind": "chart",
                "title": "Department Pay",
                "query_spec": {"tool": "pay_analysis", "args": {"cut_by": "department"}, "visual_kind": "chart"},
            },
        },
    )
    assert pin_r.status_code in (200, 201)
    pins_noaa = client.get("/api/pins?role_id=noaa_manager").json()["pins"]
    assert pins_noaa
    assert all(p.get("access_denied") is True for p in pins_noaa)


def test_ci_noaa_primary_and_secondary_small_cell_suppression(client: TestClient) -> None:
    # NOAA synthetic fixture has Full-Time=80, Part-Time=22, Other=3 (n<5) -> MUST suppress BOTH Other & Part-Time
    r = client.post(
        "/api/export-csv",
        json={
            "visual_context": {
                "tool": "workforce_cut",
                "args": {"dimension": "work_schedule", "window": "13m", "sub_agencies": ["CM54"]},
            },
            "role_id": "noaa_manager",
        },
    )
    assert r.status_code == 200
    lines = [ln for ln in r.text.strip().splitlines() if ln]
    body = "\n".join(lines[1:])
    assert "Full-Time" in body and "80" in body
    # Neither the primary (3) nor secondary complementary (22) count may appear
    assert ",3," not in body and ",22," not in body
    assert not any(ln.startswith("Other,3") or ln.startswith("Part-Time,22") for ln in lines[1:])


def test_ci_visitor_cookie_isolation_and_audit_chain(synthetic_app_bundle, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path, state_db, audit_log = synthetic_app_bundle
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("PEOPLE_ANALYTICS_PUBLIC_MODE", "1")
    monkeypatch.setenv("PEOPLE_ANALYTICS_MADE_UP", "1")
    app = create_app(db_path=db_path, state_db_path=state_db, audit_path=audit_log)

    visitor_a = TestClient(app)
    visitor_b = TestClient(app)

    r_a = visitor_a.post(
        "/api/chat",
        json={"role_id": "enterprise_analyst", "message": "How many federal employees are there?"},
    )
    assert r_a.status_code == 200
    sid = r_a.json()["session_id"]

    # Visitor B must not see Visitor A's session
    assert visitor_b.get(f"/api/sessions/{sid}?role_id=enterprise_analyst").status_code == 404
    sessions_b = visitor_b.get("/api/sessions?role_id=enterprise_analyst").json()["sessions"]
    assert all(s["id"] != sid for s in sessions_b)

    # Audit log chain across all tests must verify cleanly
    ok, count = verify_chain(audit_log)
    assert ok is True and count > 0


def test_ci_zero_naive_substring_in_low_checks_and_trap_regressions(client: TestClient) -> None:
    """Permanently kill the naive substring matching bug class in chat.py."""
    from people_mcp.analytics.entities import has_word

    chat_src = Path(__file__).resolve().parent.parent / "people_mcp" / "analytics" / "chat.py"
    raw_matches = [ln for ln in chat_src.read_text(encoding="utf-8").splitlines() if "in low" in ln]
    assert raw_matches == [], f"Naive 'in low' substring checks found in chat.py: {raw_matches[:5]}"

    # Classic substring collisions must NEVER match
    assert not has_word("steepest percentage headcount drop", "age")
    assert not has_word("please verify and clarify the tariff impact", "rif")
    assert not has_word("explain the main detail of training", "ai")
    assert not has_word("quite high equity across bureaus", "quit")
    assert not has_word("stated in the statement", "state")
    assert not has_word("determine long-running system trends", "term", "stem")
    assert not has_word("my saved chats", "save")
    # Real word & plural matches still work
    assert has_word("How many supervisors are there?", "supervisor")
    assert has_word("Break down active workforce by age", "age")
    assert has_word("Which bureaus had the most RIFs?", "rif")

    # End-to-end check: "pay satisfaction" routes to FEVS climate (NOT pay_analysis 403 for noaa_manager!)
    r_sat = client.post(
        "/api/chat",
        json={"role_id": "noaa_manager", "message": "How did NOAA score on pay satisfaction in the 2024 survey?"},
    )
    assert r_sat.status_code == 200
    assert not r_sat.json()["access_denied"]
    assert "survey" in r_sat.json()["answer_markdown"].lower() or "engagement" in r_sat.json()["answer_markdown"].lower()


def test_ci_executive_report_and_rbac_redaction(client: TestClient) -> None:
    """POST /api/report returns 6-pillar governed KPIs, insights, and distinct pinnable visuals honoring RBAC."""
    import json as _json

    r_ent = client.post("/api/report", json={"role_id": "enterprise_analyst", "window": "13m", "filters": {}})
    assert r_ent.status_code == 200
    d_ent = r_ent.json()
    assert d_ent["pay_redacted"] is False
    assert len(d_ent["kpis"]) == 6
    assert len(d_ent["insights"]) >= 4
    assert len(d_ent["visuals"]) >= 4
    assert all(v.get("query_spec") for v in d_ent["visuals"])
    # Zero duplicate chart titles or duplicate (tool, chart_mode) pairs
    titles = [v.get("title") for v in d_ent["visuals"]]
    assert len(titles) == len(set(titles)), titles
    tools = {v["query_spec"].get("tool") for v in d_ent["visuals"]}
    assert {"workforce_summary", "pay_analysis", "snapshot_cut"} <= tools, tools

    # Census HRBP also gets a clean multi-pillar brief
    r_cen = client.post("/api/report", json={"role_id": "census_hrbp", "window": "13m", "filters": {}})
    assert r_cen.status_code == 200
    d_cen = r_cen.json()
    assert d_cen["pay_redacted"] is False
    assert len(d_cen["kpis"]) == 6
    assert len(d_cen["visuals"]) >= 4

    # NOAA manager must have pay redacted and zero dollar figures or pay visuals anywhere
    r_noaa = client.post("/api/report", json={"role_id": "noaa_manager", "window": "3m", "filters": {}})
    assert r_noaa.status_code == 200
    d_noaa = r_noaa.json()
    assert d_noaa["pay_redacted"] is True
    assert len(d_noaa["kpis"]) == 6
    assert any(k["value"] == "Redacted" for k in d_noaa["kpis"])
    assert all("pay" not in (v.get("title") or "").lower() for v in d_noaa["visuals"])
    assert "$" not in _json.dumps({"kpis": d_noaa["kpis"], "insights": d_noaa["insights"], "visuals": d_noaa["visuals"]})


