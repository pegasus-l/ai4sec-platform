"""组件清单: 从公告里抽组件 + 与候选做匹配。"""
from __future__ import annotations

import json
import sqlite3

import pytest

from ai4sec_platform.domains.threats import components


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE domain_items (id INTEGER PRIMARY KEY, domain TEXT, item_type TEXT,
                                   title TEXT, payload_json TEXT);
        CREATE TABLE threat_components (
            id INTEGER PRIMARY KEY AUTOINCREMENT, repo_item_id INTEGER NOT NULL,
            repo_title TEXT NOT NULL DEFAULT '', component TEXT NOT NULL,
            evidence TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL,
            UNIQUE(repo_item_id, component)
        );
    """)
    return conn


@pytest.fixture(autouse=True)
def _clear_cache():  # type: ignore[no-untyped-def]
    components._CACHE.update({"at": 0, "index": {}})
    yield


def test_components_are_extracted_from_advisories() -> None:
    payload = {"cves": [
        {"description": "漏洞编号：CVE-2024-1 漏洞归属组件：axios 漏洞归属的版本：1.8.4"},
        {"description": "漏洞归属组件：[curl](https://gitee.com/opengauss/security) 版本：8.4"},
    ]}
    got = components.extract_components(payload)
    assert "axios" in got and "curl" in got
    assert "[curl]" not in got            # markdown 链接要去掉


def test_noise_names_are_dropped() -> None:
    got = components.extract_components({"cves": [{"description": "漏洞归属组件：crypto"}]})
    assert got == {}


def test_no_component_section_means_no_guess() -> None:
    """公告里没写归属组件就不猜 —— 猜出来的"用到了什么"不能用来排优先级。"""
    assert components.extract_components({"cves": [{"description": "一个内存破坏漏洞"}]}) == {}


def test_rebuild_writes_one_row_per_repo_and_component() -> None:
    conn = _conn()
    conn.execute("INSERT INTO domain_items VALUES (10,'threats','target','Ascend/mstt',?)",
                 (json.dumps({"cve_count": 1, "cves": [{"description": "漏洞归属组件：axios"}]}),))
    conn.execute("INSERT INTO domain_items VALUES (11,'threats','target','x/y',?)",
                 (json.dumps({"cve_count": 0, "cves": []}),))
    out = components.rebuild(conn)
    assert out == {"repos": 1, "components": 1}
    row = conn.execute("SELECT repo_title, component FROM threat_components").fetchone()
    assert row["repo_title"] == "Ascend/mstt" and row["component"] == "axios"


def test_matching_is_exact_or_containment_never_fuzzy() -> None:
    conn = _conn()
    conn.execute("INSERT INTO threat_components (repo_item_id, repo_title, component, updated_at)"
                 " VALUES (1,'a/b','mysql','x'), (2,'a/b','axios','x')")
    conn.commit()
    assert components.match_components(conn, ["mysql-server"])[0][0] == "mysql"
    assert components.match_components(conn, ["axio"]) == []        # 产品名只是组件名的一截 → 不算
    assert components.match_components(conn, ["redis"]) == []


def test_a_component_named_in_the_title_is_matched() -> None:
    """很多候选没有"产品名"字段, 但标题里就写着组件(MySQL / Vite / OpenSSL)。"""
    conn = _conn()
    conn.execute("INSERT INTO threat_components (repo_item_id, repo_title, component, updated_at)"
                 " VALUES (1,'a/b','mysql','x')")
    conn.commit()
    assert components.match_components(conn, [], text="Exploiting MySQL 8.0 auth bypass")[0][0] == "mysql"
    # 词边界: "mysqldump" 里出现 mysql 不算(会误报成组件相关)
    assert components.match_components(conn, [], text="using mysqldump") == []
