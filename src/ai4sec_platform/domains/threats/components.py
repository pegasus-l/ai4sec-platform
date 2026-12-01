"""从跟踪仓的公告里抽"这个项目用了什么开源组件"——组件清单的第一版。

为什么从这里抽而不是去抓每个仓库的依赖文件(2026-12-01 实测):
gitcode 的 `git/trees` 接口三个仓三种表现(100 条全目录 / 0 条 / 超时), 而我们有 8220 个仓,
逐仓抓清单既慢又不可靠。反过来, **项目自己的安全公告里通常写着"漏洞归属组件: axios"** ——
这本身就是"这个项目依赖 axios"的确凿证据, 而且数据已经在库里(威胁侧 CVE 记录)。

口径与边界:
- 只认公告里明确写出的组件名(`漏洞归属组件: X`), 不做语义推测;
- 组件名归一(小写、去 markdown 链接), 保留原始写法作为证据;
- 这是**"项目用过这个组件"**, 不是"这个版本受影响" —— 后者要有版本号, 公告里多数没写全。
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import Any, Iterable

#: 公告里"漏洞归属组件"的常见写法。
_COMPONENT_PATTERNS = (
    re.compile(r"漏洞归属组件[:：]\s*([^\s，,。;；|]+)"),
    re.compile(r"所属组件[:：]\s*([^\s，,。;；|]+)"),
    re.compile(r"\bcomponent[:：]\s*([A-Za-z0-9_.\-]+)", re.I),
)

#: 常见的"这不是组件名"的噪声。
_NOISE = frozenset({
    "crypto", "net", "unknown", "none", "n/a", "-", "—",
    # 2026-12-01 实测: 这些是公告模板里的栏目名/链接文字, 不是组件
    "security", "sys", "cve", "vulnerability", "vulnerabilities", "advisory",
    "patch", "commit", "issue", "pull", "github", "gitee", "gitcode", "opengauss",
})

_CACHE: dict[str, Any] = {"at": 0.0, "index": {}}
INDEX_TTL_SECONDS = 600


def _clean(raw: str) -> str:
    """去掉 markdown 链接、引号、括号; 统一小写。"""
    text = str(raw or "").strip()
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)      # [curl](https://…) → curl
    text = text.strip("[]()<>\"'`*，,。;；:：")
    return text.strip().lower()


def extract_components(payload: dict[str, Any]) -> dict[str, str]:
    """从一个仓的 payload 里抽 ``{组件名: 证据片段}``。抽不到就是空 dict, 不猜。"""
    found: dict[str, str] = {}
    for item in payload.get("cves") or []:
        if not isinstance(item, dict):
            continue
        text = str(item.get("description") or "")
        if not text:
            continue
        for pattern in _COMPONENT_PATTERNS:
            for raw in pattern.findall(text):
                name = _clean(raw)
                if not name or name in _NOISE or len(name) > 40:
                    continue
                found.setdefault(name, text[:160])
    return found


def rebuild(conn: sqlite3.Connection) -> dict[str, int]:
    """重建组件表: 清空重写(数据量小, 重写比增量对账简单且不会留旧值)。"""
    conn.execute("DELETE FROM threat_components")
    repos = 0
    rows = 0
    for row in conn.execute(
        "SELECT id, title, payload_json FROM domain_items"
        " WHERE domain = 'threats' AND item_type = 'target'"
        "   AND json_extract(payload_json, '$.cve_count') > 0"
    ):
        try:
            payload = json.loads(row[2] or "{}")
        except (TypeError, ValueError):
            continue
        comps = extract_components(payload)
        if not comps:
            continue
        repos += 1
        for name, evidence in comps.items():
            conn.execute(
                "INSERT OR REPLACE INTO threat_components (repo_item_id, repo_title, component, evidence, updated_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (int(row[0]), str(row[1] or ""), name, evidence, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            )
            rows += 1
    conn.commit()
    _CACHE.update({"at": 0.0, "index": {}})
    return {"repos": repos, "components": rows}


def index(conn: sqlite3.Connection) -> dict[str, list[str]]:
    """``{组件名: [仓库标题, …]}``, 进程内缓存 10 分钟。"""
    if _CACHE["index"] and time.time() - _CACHE["at"] < INDEX_TTL_SECONDS:
        return _CACHE["index"]
    mapping: dict[str, list[str]] = {}
    try:
        rows = list(conn.execute(
            "SELECT component, repo_title FROM threat_components ORDER BY repo_title"))
    except sqlite3.OperationalError:
        # 表还没建(迁移前的老库 / 单元测试的最小库): 当作"没有组件数据", 不影响优先级计算。
        return {}
    for component, title in rows:
        mapping.setdefault(str(component), []).append(str(title or ""))
    _CACHE.update({"at": time.time(), "index": mapping})
    return mapping


def match_components(conn: sqlite3.Connection, names: Iterable[str], text: str = "") -> list[tuple[str, list[str]]]:
    """把候选里的产品名/仓库名对上组件清单。返回 ``[(组件, [仓库…]), …]``。

    两路匹配: ① 候选的产品名/仓库名与组件名相等、或组件名出现在产品名里;
    ② 文章标题/声称效果里出现组件名(词边界)。都不做模糊相似 —— "看着像"等于噪声。
    """
    wanted = {_clean(n) for n in names if _clean(n)}
    if not wanted and not str(text or "").strip():
        return []
    mapping = index(conn)
    haystack = " " + str(text or "").lower() + " "
    hits: list[tuple[str, list[str]]] = []
    for component, titles in mapping.items():
        # 文章标题/声称效果里出现组件名(词边界), 也算"这篇讲的是这个组件"
        if len(component) >= 4 and re.search(r"(?<![a-z0-9])" + re.escape(component) + r"(?![a-z0-9])", haystack):
            hits.append((component, titles[:5]))
            continue
        for name in wanted:
            # 只允许"组件名出现在产品名里"(mysql ⊂ mysql-server); 反过来(产品名是组件名的一截)
            # 太容易把拼写错误当成命中, 不做。
            if name == component or (len(component) >= 4 and component in name):
                hits.append((component, titles[:5]))
                break
    return hits
