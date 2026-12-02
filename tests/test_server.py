"""Unit tests for the ARTEX MCP server and API client."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import httpx
import jwt
import pytest

from artex_mcp import server as mcp_mod
from artex_mcp.client import ArtexAPIError, ArtexClient


def _make_mock_client(
    routes: Dict[tuple[str, str], httpx.Response],
    recorded: List[httpx.Request],
) -> ArtexClient:
    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        key = (request.method, request.url.path)
        if key in routes:
            return routes[key]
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
        "list_task_findings",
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
                200, json=[{"id": 1, "severity": "high", "title": "SQLi"}]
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
    assert findings[0]["title"] == "SQLi"
    assert recorded[0].url.params["task"] == "5"

    assert mcp_mod.get_task_graph("5") == {"nodes": [], "edges": []}

    mcp_mod.list_assets(asset_type="web_service", company_id=1, limit=20, offset=10)
    assert recorded[2].url.params["type"] == "web_service"
    assert recorded[2].url.params["company_id"] == "1"
    assert recorded[2].url.params["limit"] == "20"
    assert recorded[2].url.params["offset"] == "10"

    mcp_mod.search_traffic(limit=10, page=2, host="example.com", method="POST")
    assert recorded[3].url.params["size"] == "10"
    assert recorded[3].url.params["page"] == "2"
    assert recorded[3].url.params["host"] == "example.com"
    assert recorded[3].url.params["method"] == "POST"

    assert mcp_mod.list_companies() == [{"id": 1, "name": "Acme"}]
    assert mcp_mod.list_task_categories() == [{"id": 1, "name": "Web"}]
    assert mcp_mod.list_llm_profiles() == {"profiles": []}
