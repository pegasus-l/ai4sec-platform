"""writeup 专源采集步骤(2026-12-14)。

这一层最容易出的三个错都**不会报错**:
- 拉不到源被写成"今天没有新文章" → 源坏了没人知道;
- 不去重/不跳过已收录 → 同一篇每晚重跑, 评审 token 白烧;
- 日期不过滤 → 首次接入把整个历史回填进来, 一晚上把队列塞满。
"""
from __future__ import annotations

import sqlite3

import pytest

from ai4sec_platform.core.config import load_settings
from ai4sec_platform.db.models import init_db
from ai4sec_platform.pipelines.context import PipelineContext
from ai4sec_platform.pipelines.steps import writeup_feeds as feeds_module

RSS = b"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>x</title>
<item><title>CVE-2024-0001 PoC</title><link>https://blog.example/a</link>
<pubDate>Mon, 01 Dec 2026 10:00:00 GMT</pubDate><description>&lt;p&gt;hello&lt;/p&gt;</description></item>
<item><title>no link</title><description>skip me</description></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry><title>Atom post</title><link href="https://site.example/post"/><published>2026-12-02T00:00:00Z</published>
<summary>sum</summary></entry>
</feed>"""


@pytest.fixture()
def conn() -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    init_db(c)
    return c


def _context(conn: sqlite3.Connection, params: dict | None = None) -> PipelineContext:
    return PipelineContext(run_id="run_feeds", pipeline_name="vulnerabilities.writeup_feed_pipeline",
                           domain="vulnerabilities", settings=load_settings(), conn=conn,
                           artifact_store=object(), params=params or {})


def test_rss_and_atom_are_both_parsed() -> None:
    rss = feeds_module.parse_feed(RSS, source="blog")
    assert len(rss) == 1                     # 没有链接的条目被丢掉
    assert rss[0]["url"] == "https://blog.example/a"
    assert rss[0]["feed"] == "blog"
    assert "hello" in rss[0]["summary"]      # HTML 被剥掉
    atom = feeds_module.parse_feed(ATOM, source="site")
    assert atom[0]["url"] == "https://site.example/post"


def test_dates_are_parsed_in_both_formats() -> None:
    assert feeds_module._parse_date("Mon, 01 Dec 2026 10:00:00 GMT") is not None
    assert feeds_module._parse_date("2026-12-02T00:00:00Z") is not None
    assert feeds_module._parse_date("") is None


def test_the_step_writes_candidates_and_hands_them_downstream(conn, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(feeds_module, "_fetch", lambda url, timeout=25: RSS if "blog" in url else ATOM)
    step = feeds_module.CollectWriteupFeedCandidatesStep(feeds=[
        {"name": "blog", "url": "https://blog.example/feed", "limit": 5},
        {"name": "site", "url": "https://site.example/feed", "limit": 5},
    ])
    context = _context(conn)
    result = step.run(context)
    assert result.metrics["candidates"] == 2
    assert result.metrics["per_feed"] == {"blog": 1, "site": 1}
    rows = conn.execute("SELECT source, source_url FROM domain_items WHERE item_type='search_candidate'").fetchall()
    assert {r["source"] for r in rows} == {"writeup_feed:blog", "writeup_feed:site"}
    # 下游 crawl 步骤就从这里取候选
    assert len(context.outputs["vulnerability_search_candidates"]) == 2


def test_a_broken_feed_is_reported_not_silently_empty(conn, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    def boom(url, timeout=25):
        raise OSError("connection reset")

    monkeypatch.setattr(feeds_module, "_fetch", boom)
    step = feeds_module.CollectWriteupFeedCandidatesStep(feeds=[{"name": "bad", "url": "https://x/feed"}])
    result = step.run(_context(conn))
    assert result.metrics["candidates"] == 0
    assert result.metrics["feed_errors"] and "bad" in result.metrics["feed_errors"][0]


def test_already_accepted_urls_are_skipped(conn, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    conn.execute(
        "INSERT INTO domain_items (domain, item_type, title, status, source, source_url,"
        " payload_json, created_at, updated_at) VALUES ('vulnerabilities','material_review',"
        " 'old','accept','x','https://blog.example/a','{}','now','now')")
    conn.commit()
    monkeypatch.setattr(feeds_module, "_fetch", lambda url, timeout=25: RSS)
    result = feeds_module.CollectWriteupFeedCandidatesStep(
        feeds=[{"name": "blog", "url": "https://blog.example/feed"}]).run(_context(conn))
    assert result.metrics["candidates"] == 0
    assert result.metrics["skipped_existing"] == 1


def test_old_items_are_filtered_by_max_age(conn, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    old = RSS.replace(b"Mon, 01 Dec 2026", b"Mon, 01 Jan 2020")
    monkeypatch.setattr(feeds_module, "_fetch", lambda url, timeout=25: old)
    result = feeds_module.CollectWriteupFeedCandidatesStep(
        feeds=[{"name": "blog", "url": "https://blog.example/feed"}]).run(_context(conn))
    assert result.metrics["candidates"] == 0
