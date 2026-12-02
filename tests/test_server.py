"""Unit tests for the ARTEX MCP server and API client."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Dict, List

import anyio
import httpx
import jwt
import pytest

from artex_mcp import server as mcp_mod
from artex_mcp.client import ArtexAPIError, ArtexClient


def _make_mock_client(
    routes: Dict[tuple[str, str], httpx.Response | Callable[[httpx.Request], httpx.Response]],
    recorded: List[httpx.Request],
) -> ArtexClient:
    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        key = (request.method, request.url.path)
        if key in routes:
            entry = routes[key]
            return entry(request) if callable(entry) else entry
        return httpx.Response(404, json={"error": f"Unhandled route {key}"})

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    return ArtexClient(
        base_url="http://127.0.0.1:8787",
        token="test-jwt-token",
        http_client=http_client,
    )


def test_jwt_auto_signing_and_caching(tmp_path: Path) -> None:
    key_file = tmp_path / "jwt.key"
    secret = "0123456789abcdef0123456789abcdef"
    key_file.write_text(secret, encoding="utf-8")

    client = ArtexClient(base_url="http://127.0.0.1:8787", jwt_key_path=key_file)
    token1 = client._get_jwt_token()
    token2 = client._get_jwt_token()

    assert token1 == token2
    decoded = jwt.decode(token1, secret, algorithms=["HS256"])
    assert decoded["sub"] == "ARTEX"
    assert decoded["pwd"] == 1


def test_missing_jwt_key_raises_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARTEX_TOKEN", raising=False)
    monkeypatch.delenv("ARTEX_JWT_KEY_PATH", raising=False)
    missing = tmp_path / "does-not-exist.key"
    client = ArtexClient(jwt_key_path=missing)

    with pytest.raises(RuntimeError, match="Configured jwt.key not found"):
        client._get_jwt_token()


def test_api_error_surfaces_status_and_message() -> None:
    recorded: List[httpx.Request] = []
    client = _make_mock_client(
        {
            ("GET", "/api/tasks/999"): httpx.Response(404, json={"error": "task not found"}),
        },
        recorded,
    )

    with pytest.raises(ArtexAPIError) as exc_info:
        client.request("GET", "/api/tasks/999")

    assert exc_info.value.status_code == 404
    assert "task not found" in str(exc_info.value)


def test_registered_mcp_tools_match_expected_set() -> None:
    tool_names = {tool.name for tool in mcp_mod.server._tool_manager.list_tools()}
    expected = {
        "list_tasks",
        "get_task",
        "spawn_task",
        "pause_task",
        "resume_task",
        "add_task_hint",
        "wait_for_task",
        "analyze_task",
        "run_task_and_analyze",
        "list_task_findings",
        "get_finding_detail",
        "get_task_report",
        "get_task_graph",
        "list_companies",
        "list_task_categories",
        "list_llm_profiles",
        "list_assets",
        "search_traffic",
    }
    assert tool_names == expected


def test_list_tasks_filters_and_company_query(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: List[httpx.Request] = []
    tasks_payload = {
        "tasks": [
            {"id": "1", "status": "running", "category_id": 2},
            {"id": "2", "status": "done", "category_id": 2},
            {"id": "3", "status": "running", "category_id": 5},
        ],
        "active": "1",
    }
    mock_client = _make_mock_client(
        {("GET", "/api/tasks"): httpx.Response(200, json=tasks_payload)},
        recorded,
    )
    monkeypatch.setattr(mcp_mod, "client", mock_client)

    result = mcp_mod.list_tasks(status="running", company_id=4, category_id=2, limit=1)
    assert result == [{"id": "1", "status": "running", "category_id": 2}]
    assert recorded[0].url.params["company"] == "4"
    assert recorded[0].headers["Authorization"] == "Bearer test-jwt-token"


def test_spawn_task_posts_task_and_activates(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: List[httpx.Request] = []
    mock_client = _make_mock_client(
        {
            ("POST", "/api/tasks"): httpx.Response(200, json={"id": "42", "status": "created"}),
            ("POST", "/api/active"): httpx.Response(200, json={"active": "42"}),
        },
        recorded,
    )
    monkeypatch.setattr(mcp_mod, "client", mock_client)

    res = mcp_mod.spawn_task(
        goal="Map endpoints on https://target.local",
        name="Recon",
        company_ids=[3],
        seed_first_intent=True,
        parent_ref="7",
    )
    assert res["id"] == "42"
    assert len(recorded) == 2

    create_body = json.loads(recorded[0].content)
    assert create_body["goal"] == "Map endpoints on https://target.local"
    assert create_body["name"] == "Recon"
    assert create_body["company_ids"] == [3]
    assert create_body["seed_first_intent"] is True
    assert create_body["source_task_ids"] == ["7"]
    assert "llm_profile_ids" not in create_body

    active_body = json.loads(recorded[1].content)
    assert active_body == {"id": "42"}


def test_pause_resume_and_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: List[httpx.Request] = []
    mock_client = _make_mock_client(
        {
            ("POST", "/api/tasks/12/control"): httpx.Response(200, json={"ok": True}),
            ("POST", "/api/tasks/12/goals"): httpx.Response(200, json={"id": 99}),
        },
        recorded,
    )
    monkeypatch.setattr(mcp_mod, "client", mock_client)

    mcp_mod.pause_task("12")
    mcp_mod.resume_task("12")
    mcp_mod.add_task_hint("12", hints=[{"text": "Check /admin"}, {"text": "Inspect cookies"}])

    assert json.loads(recorded[0].content) == {"action": "pause"}
    assert json.loads(recorded[1].content) == {"action": "resume"}
    assert json.loads(recorded[2].content) == {
        "text": "[Operator Hint] Check /admin ; Inspect cookies"
    }

    with pytest.raises(ValueError, match="Provide 'text' or a non-empty 'hints' list"):
        mcp_mod.add_task_hint("12", text="   ")


def test_findings_graph_assets_and_traffic(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: List[httpx.Request] = []
    mock_client = _make_mock_client(
        {
            ("GET", "/api/exploration/findings"): httpx.Response(
                200, json=[{"id": "1", "finding_id": "10", "severity": "high", "name": "SQLi"}]
            ),
            ("GET", "/api/exploration/findings/10"): httpx.Response(
                200,
                json={"id": "1", "finding_id": "10", "severity": "high", "name": "SQLi", "report": "# Proof"},
            ),
            ("GET", "/api/report"): httpx.Response(
                200, text="# ARTEX Report", headers={"content-type": "text/markdown"}
            ),
            ("GET", "/api/tasks/5/coverage-graph"): httpx.Response(
                200, json={"nodes": [], "edges": []}
            ),
            ("GET", "/api/assets"): httpx.Response(200, json={"items": [], "total": 0}),
            ("GET", "/api/traffic"): httpx.Response(200, json={"exchanges": [], "total": 0}),
            ("GET", "/api/companies"): httpx.Response(200, json=[{"id": 1, "name": "Acme"}]),
            ("GET", "/api/task-categories"): httpx.Response(200, json=[{"id": 1, "name": "Web"}]),
            ("GET", "/api/llm"): httpx.Response(200, json={"profiles": []}),
        },
        recorded,
    )
    monkeypatch.setattr(mcp_mod, "client", mock_client)

    findings = mcp_mod.list_task_findings("5")
    assert findings[0]["name"] == "SQLi"
    assert recorded[0].url.params["task"] == "5"

    detail = mcp_mod.get_finding_detail("10", context_task_id="5")
    assert detail["report"] == "# Proof"
    assert recorded[1].url.params["context_task"] == "5"

    report_md = mcp_mod.get_task_report("5")
    assert report_md == "# ARTEX Report"
    assert recorded[2].url.params["task"] == "5"

    assert mcp_mod.get_task_graph("5") == {"nodes": [], "edges": []}

    mcp_mod.list_assets(asset_type="web_service", company_id=1, limit=20, offset=10)
    assert recorded[4].url.params["type"] == "web_service"
    assert recorded[4].url.params["company_id"] == "1"
    assert recorded[4].url.params["limit"] == "20"
    assert recorded[4].url.params["offset"] == "10"

    mcp_mod.search_traffic(limit=10, page=2, host="example.com", method="POST")
    assert recorded[5].url.params["size"] == "10"
    assert recorded[5].url.params["page"] == "2"
    assert recorded[5].url.params["host"] == "example.com"
    assert recorded[5].url.params["method"] == "POST"

    assert mcp_mod.list_companies() == [{"id": 1, "name": "Acme"}]
    assert mcp_mod.list_task_categories() == [{"id": 1, "name": "Web"}]
    assert mcp_mod.list_llm_profiles() == {"profiles": []}


def test_wait_for_task_polls_until_done_and_pauses(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: List[httpx.Request] = []
    statuses = iter(["created", "running", "done"])

    def task_handler(_: httpx.Request) -> httpx.Response:
        status = next(statuses)
        return httpx.Response(200, json={"id": "77", "status": status, "goals_met": 1, "goals_total": 1})

    mock_client = _make_mock_client(
        {
            ("GET", "/api/tasks/77"): task_handler,
            ("GET", "/api/intercept/pending"): httpx.Response(200, json={"pending": []}),
        },
        recorded,
    )
    monkeypatch.setattr(mcp_mod, "client", mock_client)

    res = anyio.run(
        lambda: mcp_mod.wait_for_task("77", poll_interval_seconds=0.01, max_wait_seconds=5.0)
    )
    assert res["status"] == "done"
    assert res["terminal"] is True
    assert res["paused"] is False
    assert res["timed_out_waiting"] is False
    assert res["polls"] == 3

    paused_client = _make_mock_client(
        {
            ("GET", "/api/tasks/88"): httpx.Response(200, json={"id": "88", "status": "paused"}),
            ("GET", "/api/intercept/pending"): httpx.Response(
                200, json={"pending": [{"id": 3, "task_id": "88", "reason": "target gate"}]}
            ),
        },
        recorded,
    )
    monkeypatch.setattr(mcp_mod, "client", paused_client)

    paused_res = anyio.run(
        lambda: mcp_mod.wait_for_task("88", poll_interval_seconds=0.01, max_wait_seconds=5.0)
    )
    assert paused_res["paused"] is True
    assert paused_res["terminal"] is False
    assert len(paused_res["pending_intercepts"]) == 1


def test_run_task_and_analyze_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: List[httpx.Request] = []
    statuses = iter(["running", "done"])

    def task_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": "101", "status": next(statuses, "done")})

    mock_client = _make_mock_client(
        {
            ("POST", "/api/tasks"): httpx.Response(200, json={"id": "101", "status": "created"}),
            ("POST", "/api/active"): httpx.Response(200, json={"active": "101"}),
            ("GET", "/api/tasks/101"): task_handler,
            ("GET", "/api/tasks/101/outcome"): httpx.Response(200, json={"tokens": 1200}),
            ("GET", "/api/tasks/101/coverage"): httpx.Response(200, json={"enabled": True}),
            ("GET", "/api/exploration/findings"): httpx.Response(
                200,
                json=[
                    {
                        "id": "1",
                        "finding_id": "55",
                        "severity": "critical",
                        "name": "Auth Bypass",
                        "status": "confirmed",
                        "poe_level": 2,
                    }
                ],
            ),
            ("GET", "/api/exploration/findings/55"): httpx.Response(
                200,
                json={
                    "id": "1",
                    "finding_id": "55",
                    "severity": "critical",
                    "name": "Auth Bypass",
                    "status": "confirmed",
                    "verification_status": "verified",
                    "poe_level": 2,
                    "report": "## Auth Bypass\nFull PoE details",
                },
            ),
            ("GET", "/api/exploration/intents"): httpx.Response(
                200, json=[{"id": "9", "status": "done"}]
            ),
            ("GET", "/api/intercept/pending"): httpx.Response(200, json={"pending": []}),
            ("GET", "/api/report"): httpx.Response(
                200, text="# Final Pentest Report\n1 Critical", headers={"content-type": "text/markdown"}
            ),
        },
        recorded,
    )
    monkeypatch.setattr(mcp_mod, "client", mock_client)

    analysis = anyio.run(
        lambda: mcp_mod.run_task_and_analyze(
            goal="Audit auth on https://target.local",
            poll_interval_seconds=0.01,
            max_wait_seconds=5.0,
            include_intents=True,
        )
    )

    assert analysis["task_id"] == "101"
    assert analysis["status"] == "done"
    assert analysis["terminal"] is True
    assert analysis["execution"]["polls"] == 2
    assert analysis["outcome"] == {"tokens": 1200}
    assert analysis["coverage"] == {"enabled": True}
    assert analysis["findings_summary"] == {
        "total": 1,
        "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0, "other": 0},
        "verified_count": 1,
        "poe_count": 1,
        "titles": ["Auth Bypass"],
    }
    assert analysis["findings"][0]["report"] == "## Auth Bypass\nFull PoE details"
    assert analysis["intents_summary"] == {"total": 1, "by_status": {"done": 1}}
    assert len(analysis["intents"]) == 1
    assert analysis["report_markdown"] == "# Final Pentest Report\n1 Critical"
