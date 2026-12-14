"""按"writeup 专源"直接采集候选(2026-12-14)。

为什么不塞进 anysearch:
- **品类不同**: 全网搜索捞到的是新闻/清单(实测 81% 天生不可用); 专源本身就是"讲清前因后果的文章";
- **指标要分开**: 这条链的素材通过率、写复现预筛通过率要和搜索源对比 —— 混在一个 run 里就算不出来。

候选形态与 anysearch 完全一致(`search_candidate` + `context.outputs["vulnerability_search_candidates"]`),
所以下游 crawl / extract / review 四个步骤一行都不用改。

三条边界:
1. **只收站内文章页**, 不收"索引/汇总"页(那类会在评审阶段被当清单页拒掉);
2. **按发布时间过滤**: 只收最近 ``max_age_days`` 天内(首次接入也不回填全部历史);
3. **失败不静默**: 拉不到的源写进 metrics 的 ``feed_errors``, 并落一条质量审计 —— 源静默变空是最难发现的故障。
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import yaml

from ai4sec_platform.db import repositories as repo
from ai4sec_platform.pipelines.context import PipelineContext
from ai4sec_platform.pipelines.results import StepResult

USER_AGENT = "Mozilla/5.0 (compatible; ai4sec-writeup-feeds/1.0)"

#: 没有配置文件时的兜底清单(都是 2026-12-14 实测可抓的源)。
DEFAULT_FEEDS: tuple[dict[str, Any], ...] = (
    {"name": "watchtowr", "url": "https://www.watchtowr.com/rss/", "limit": 20},
    {"name": "0xdf", "url": "https://0xdf.gitlab.io/feed.xml", "limit": 20},
    {"name": "ctftime", "url": "https://ctftime.org/writeups/rss/", "limit": 20},
    {"name": "infosecwriteups", "url": "https://infosecwriteups.com/feed", "limit": 20},
    {"name": "projectzero", "url": "https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss", "limit": 10},
    {"name": "portswigger", "url": "https://portswigger.net/research/rss", "limit": 10},
)

DEFAULT_MAX_AGE_DAYS = 21


def _load_config(project_root: str) -> dict[str, Any]:
    """读 ``configs/writeup_feeds.yaml``; 缺失就用兜底清单(不因配置缺失把整条链停掉)。"""
    path = f"{project_root}/configs/writeup_feeds.yaml"
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        return {"feeds": list(DEFAULT_FEEDS), "max_age_days": DEFAULT_MAX_AGE_DAYS}
    except Exception:
        return {"feeds": list(DEFAULT_FEEDS), "max_age_days": DEFAULT_MAX_AGE_DAYS}
    feeds = [feed for feed in (data.get("feeds") or []) if isinstance(feed, dict) and feed.get("url")]
    return {"feeds": feeds or list(DEFAULT_FEEDS), "max_age_days": int(data.get("max_age_days") or DEFAULT_MAX_AGE_DAYS)}


def _fetch(url: str, timeout: int = 25) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return response.read()


def _parse_date(raw: str) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        parsed = parsedate_to_datetime(text)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_feed(raw: bytes, *, source: str) -> list[dict[str, Any]]:
    """解析 RSS / Atom。返回 ``[{title,url,published,summary,feed}]``。

    只认有链接的条目 —— 没有链接就抓不到正文, 这条候选没有意义。
    """
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []
    items: list[dict[str, Any]] = []
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag not in ("item", "entry"):
            continue
        title = link = published = summary = ""
        for child in node:
            name = child.tag.rsplit("}", 1)[-1]
            if name == "link":
                link = (child.attrib.get("href") or child.text or "").strip() or link
            elif name == "title":
                title = (child.text or "").strip()
            elif name in ("pubDate", "published", "updated", "date"):
                published = published or (child.text or "").strip()
            elif name in ("description", "summary", "content", "encoded"):
                summary = summary or (child.text or "").strip()
        link = link.strip()
        if not link.startswith("http"):
            continue
        items.append({"title": title or link, "url": link, "published": published,
                      "summary": _strip_html(summary)[:600], "feed": source})
    return items


def _strip_html(text: str) -> str:
    import re

    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", str(text or ""))
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return " ".join(text.replace("&nbsp;", " ").split())


def _existing_urls(conn) -> set[str]:
    rows = conn.execute(
        "SELECT DISTINCT source_url FROM domain_items"
        " WHERE domain='vulnerabilities' AND item_type='material_review'"
        "   AND source_url != '' AND status='accept'"
    ).fetchall()
    return {str(row["source_url"]) for row in rows}


@dataclass
class CollectWriteupFeedCandidatesStep:
    name: str = "collect_writeup_feed_candidates"
    step_type: str = "collect"
    feeds: list[dict[str, Any]] = field(default_factory=list)   # 测试注入用

    def run(self, context: PipelineContext) -> StepResult:
        config = _load_config(str(context.settings.project_root))
        feeds = self.feeds or [f for f in config["feeds"] if f.get("enabled", True)]
        max_age_days = int(config["max_age_days"])
        cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)

        per_feed: dict[str, int] = {}
        feed_errors: list[str] = []
        raw_items: list[dict[str, Any]] = []
        for feed in feeds:
            name = str(feed.get("name") or feed.get("url"))
            try:
                raw = _fetch(str(feed["url"]))
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                feed_errors.append(f"{name}: {str(exc)[:120]}")
                per_feed[name] = 0
                continue
            parsed = parse_feed(raw, source=name)
            fresh = [item for item in parsed if (d := _parse_date(item["published"])) is None or d >= cutoff]
            limit = int(feed.get("limit") or 20)
            fresh = fresh[:limit]
            per_feed[name] = len(fresh)
            raw_items.extend(fresh)

        # 去重(跨源同一条链接只收一次) + 跳过已收录的
        seen: set[str] = set()
        candidates: list[dict[str, Any]] = []
        for item in raw_items:
            url = str(item["url"])
            if url in seen:
                continue
            seen.add(url)
            candidates.append(item)
        existing = _existing_urls(context.conn)
        kept = [item for item in candidates if item["url"] not in existing]
        skipped_existing = len(candidates) - len(kept)

        for item in kept:
            repo.create_domain_item(
                context.conn,
                domain="vulnerabilities",
                item_type="search_candidate",
                title=str(item["title"])[:300],
                summary=str(item["summary"]),
                score=None,
                status="candidate",
                source=f"writeup_feed:{item['feed']}",
                source_url=str(item["url"]),
                tags=["writeup_feed", str(item["feed"]), "candidate"],
                metrics={"pipeline_run": context.run_id, "published": item["published"]},
                payload=item,
            )
        context.conn.commit()
        repo.create_quality_audit(
            context.conn, domain="vulnerabilities", audit_type="writeup_feed_source_quality",
            status="pass" if kept else "warn", score=1.0 if kept else 0.2,
            summary=f"writeup 专源候选 {len(kept)} 条(跳过已收录 {skipped_existing}), 失败源 {len(feed_errors)} 个。",
            details={"per_feed": per_feed, "feed_errors": feed_errors},
        )
        context.outputs["vulnerability_search_candidates"] = kept
        return StepResult(metrics={"candidates": len(kept), "raw": len(raw_items),
                                   "skipped_existing": skipped_existing,
                                   "per_feed": per_feed, "feed_errors": feed_errors})
