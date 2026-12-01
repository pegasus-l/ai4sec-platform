"""研究复现 API(T2)。一行任务 = "把这一篇 writeup 真的跑一遍"。

8 个端点:

    GET    /api/writeup-repro/tasks                    列表(按状态/结论筛, 服务端分页)
    GET    /api/writeup-repro/tasks/{id}               详情(含 spec / 证据 / 日志)
    POST   /api/writeup-repro/tasks                    建任务(同一素材幂等)
    POST   /api/writeup-repro/tasks/{id}/spec          调模型生成 spec 并校验
    PATCH  /api/writeup-repro/tasks/{id}/spec          人工改 spec(spec_source=human)
    POST   /api/writeup-repro/tasks/{id}/transition    状态机迁移(执行器调)
    POST   /api/writeup-repro/tasks/{id}/run           真的跑一遍(T3, 后台线程)
    POST   /api/writeup-repro/tasks/{id}/stop          停止正在跑的任务
    POST   /api/writeup-repro/tasks/{id}/cancel        人取消
    GET    /api/writeup-repro/tasks/{id}/report        八节复现报告(没生成过 → 404)
    POST   /api/writeup-repro/tasks/{id}/report        生成/重生成报告(模型报错 → 502, 一行不写)
    POST   /api/writeup-repro/tasks/{id}/extract       从报告抽 recipe + pattern(抽不出 → 200 + reasons)
    GET    /api/writeup-repro/recipes                  固化下来的"这一类怎么跑"
    GET    /api/writeup-repro/patterns                 固化下来的"这一类怎么找"
    GET    /api/writeup-repro/tasks/{id}/skill         这条任务会导出成哪些审计 skill 文件(markdown)
    GET    /api/writeup-repro/stats                    漏斗统计(含产物计数)

鉴权由 ``ASISSessionMiddleware`` 统一处理(``/api/*`` 一律 401), 这里不重复写。
"谁建的"取 ``current_user`` —— 不写空串, 空串在页面上分不清"没登录"和"没记录"。

错误口径(与领域层一致, 不在这里改判):

- 素材不可复现 / 已是终态 → **400**, 带原因;
- 模型不可用或返回不成形 → **503/502**, 且**不落任何结论** —— 下一轮重试;
- 原文没写清(repo 找不到引用)→ **200**, 任务落 ``cannot_repro + article_incomplete``。
  这是结论, 不是错误。
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ai4sec_platform.app.dependencies import current_user, get_db
from ai4sec_platform.domains.capabilities.writeup_repro import candidates as candidates_module
from ai4sec_platform.domains.capabilities.writeup_repro import executor
from ai4sec_platform.domains.capabilities.writeup_repro import metrics as metrics_module
from ai4sec_platform.domains.capabilities.writeup_repro import recipes as recipes_module
from ai4sec_platform.domains.capabilities.writeup_repro import report as report_module
from ai4sec_platform.domains.capabilities.writeup_repro import skill_export as skill_module
from ai4sec_platform.domains.capabilities.writeup_repro import spec as spec_module
from ai4sec_platform.domains.capabilities.writeup_repro import store, tasks

router = APIRouter(prefix="/writeup-repro", tags=["writeup-repro"])

_DOMAIN = "vulnerabilities"


class CreateTaskBody(BaseModel):
    material_id: int = Field(..., gt=0, description="domain_items.id, domain=vulnerabilities")
    case_id: int | None = Field(None, gt=0, description="关联的漏洞案例, 可空")
    trigger: str = Field("manual", max_length=32)


class SpecBody(BaseModel):
    """人工编辑的 spec(§5.3)。整份替换, 不做字段级合并 —— 半份新半份旧最难解释。"""

    spec: dict[str, Any]


class TransitionBody(BaseModel):
    to_state: str = Field(..., max_length=32)
    verdict: str = Field("", max_length=32)
    failure_reason: str = Field("", max_length=64)
    container_name: str | None = Field(None, max_length=200)
    session_id: str | None = Field(None, max_length=200)
    log: str | None = None
    duration_seconds: int | None = Field(None, ge=0)
    tool_calls: int | None = Field(None, ge=0)
    review_verdict: str | None = Field(None, max_length=32)
    review_reason: str | None = None
    recipe_id: int | None = Field(None, gt=0)
    evidence: dict[str, Any] | None = None
    recipe: dict[str, Any] | None = None


def _material(conn: sqlite3.Connection, material_id: int) -> dict[str, Any] | None:
    """读素材正文。列表接口一律 ``SELECT *`` 是库体积的老坑, 这里只要三列。"""
    conn.row_factory = conn.row_factory or sqlite3.Row
    row = conn.execute(
        "SELECT id, title, source_url, payload_json FROM domain_items "
        "WHERE id = ? AND domain = ? AND item_type = 'material'",
        (int(material_id), _DOMAIN),
    ).fetchone()
    if row is None:
        return None
    try:
        payload = json.loads(row["payload_json"] or "{}")
    except ValueError:
        payload = {}
    return {
        "id": row["id"],
        "title": row["title"] or "",
        "url": row["source_url"] or "",
        "cleaned_text": str(payload.get("cleaned_text") or payload.get("markdown") or ""),
    }


def _materials(conn: sqlite3.Connection, ids: list[int]) -> dict[int, dict[str, Any]]:
    """批量取素材标题/链接(三列, 不碰 payload)。

    列表页每一条任务都挂着"是哪篇文章", 逐条 ``_material()`` 会变成 N+1 —— 而 ``_material``
    还要把 payload 整块读出来解 cleaned_text, 在 15GB 量级的库上按条读是最不该做的事。
    """
    unique = sorted({int(i) for i in ids if i})
    if not unique:
        return {}
    conn.row_factory = conn.row_factory or sqlite3.Row
    marks = ",".join("?" * len(unique))
    rows = conn.execute(
        f"SELECT id, title, source_url FROM domain_items"
        f" WHERE domain = ? AND item_type = 'material' AND id IN ({marks})",
        [_DOMAIN, *unique],
    ).fetchall()
    return {
        int(row["id"]): {
            "id": int(row["id"]),
            "title": row["title"] or "",
            "url": row["source_url"] or "",
        }
        for row in rows
    }


def _products(conn: sqlite3.Connection, task_ids: list[int]) -> dict[int, dict[str, bool]]:
    """这批任务各自有没有 报告 / 配方 / 规律。

    三条 ``IN`` 查询各取一次主键集合, 不用三条 LEFT JOIN 拼一张宽表 —— 一个任务最多一行报告、
    一行配方、一行规律, 拼表只会把"某一条缺失"写成 NULL, 页面还得再判一次。
    """
    unique = sorted({int(i) for i in task_ids if i})
    if not unique:
        return {}
    marks = ",".join("?" * len(unique))
    reports = {int(r[0]) for r in conn.execute(
        f"SELECT task_id FROM writeup_repro_reports WHERE task_id IN ({marks})", unique)}
    recipes = {int(r[0]) for r in conn.execute(
        f"SELECT task_id FROM writeup_repro_recipes WHERE task_id IN ({marks})", unique)}
    patterns = {int(r[0]) for r in conn.execute(
        f"SELECT report_id FROM writeup_repro_patterns WHERE report_id IN ({marks})", unique)}
    return {
        task_id: {
            "report": task_id in reports,
            "recipe": task_id in recipes,
            "pattern": task_id in patterns,
        }
        for task_id in unique
    }


def _decorate(conn: sqlite3.Connection, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """列表/详情共用的一层展示信息: 素材标题链接 + 三件产物有没有 + 该素材跑过几遍。"""
    materials = _materials(conn, [int(t.get("material_id") or 0) for t in items])
    products = _products(conn, [int(t.get("id") or 0) for t in items])
    history = tasks.attempts_by_material(
        conn, [int(t.get("material_id") or 0) for t in items],
    )
    for task in items:
        # None(素材被删/查不到)与"空标题"是两件事, 页面据此决定挂不挂链接。
        task["material"] = materials.get(int(task.get("material_id") or 0))
        task["products"] = products.get(int(task.get("id") or 0)) or {
            "report": False, "recipe": False, "pattern": False,
        }
        # 折叠视图一个素材只剩一行, "另一遍发生过什么"必须跟在这一行上 ——
        # 否则用户只能靠切换筛选才拼得出历史。
        task["attempts"] = history.get(int(task.get("material_id") or 0), [])
    return items


def _must_get(conn: sqlite3.Connection, task_id: int) -> dict[str, Any]:
    task = tasks.get_task(conn, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"任务 {task_id} 不存在")
    return _decorate(conn, [task])[0]


# ---------------------------------------------------------------- 任务

@router.get("/tasks")
def list_tasks(
    status: str | None = Query(None, description="pending|spec_ready|queued|running|终态"),
    verdict: str | None = Query(None, description="success|partial|cannot_repro|failed|blocked"),
    material_id: int | None = Query(None, gt=0),
    active: bool | None = Query(None, description="true 只看未结束的, false 只看终态; 与 status 互斥"),
    latest_only: bool = Query(
        False,
        description="true = 按素材折叠, 一个素材只留符合筛选的最后一遍(重跑会开出多行)",
    ),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    if status and status not in tasks.STATES:
        raise HTTPException(status_code=400, detail=f"未知状态 {status!r}; 可选: {', '.join(tasks.STATES)}")
    if verdict and verdict not in tasks.VERDICT_STATES:
        raise HTTPException(status_code=400, detail=f"未知 verdict {verdict!r}; 可选: {', '.join(tasks.VERDICT_STATES)}")
    if active is not None and status:
        raise HTTPException(status_code=400, detail="active 与 status 只能给一个(否则两个条件谁说了算说不清)")
    items, total = tasks.list_tasks(
        conn, status=status, verdict=verdict, material_id=material_id,
        active=active, latest_only=latest_only, limit=limit, offset=offset,
    )
    return {"items": _decorate(conn, items), "total": total, "limit": limit, "offset": offset}


@router.get("/candidates")
def list_candidates(
    priority: str | None = Query(None, description="P0|P1|P2"),
    screenable: bool = Query(True, description="false = 看被预筛拒掉的"),
    q: str | None = Query(None, description="标题/仓库/CVE 关键词"),
    has_task: bool | None = Query(None, description="true 只看已建任务的"),
    limit: int = Query(30, ge=1, le=200),
    offset: int = Query(0, ge=0),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """候选列表(带优先级)。**只回列表需要的列**, 不碰素材 payload。"""
    try:
        items, total = candidates_module.list_candidates(
            conn, priority=priority, screenable=screenable, q=q, has_task=has_task,
            limit=limit, offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/candidates/stats")
def candidate_stats(conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """按优先级统计(只算可复现的)。P0 为 0 是**事实**, 页面要写清"暂无资产命中"。"""
    return candidates_module.stats(conn)


@router.get("/stats")
def task_stats(conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """漏斗。``cannot_repro``(原文的锅)与 ``failed``(我们的锅)分列, 不合并。"""
    counts = tasks.stats(conn)
    counts["products"] = recipes_module.counts(conn)
    return counts


@router.get("/metrics")
def compounding_metrics(conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """T5.3 复利指标: 复用命中(强/弱)、有/无复用的耗时差、recipe 与 pattern 的沉淀质量。

    与 ``/stats`` 的区别: 那个是**漏斗**(每条任务落在哪个状态), 这个是**复利**(经验有没有
    真的被用上、用了之后是不是更省)。两者不可互相替代。
    """
    return metrics_module.summary(conn)


@router.get("/tasks/{task_id}")
def get_task(task_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    return _must_get(conn, task_id)


@router.post("/tasks")
def create_task(
    body: CreateTaskBody,
    request: Request,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """建任务。同一素材重复建**不插新行**, 返回已有的那一条(``created=false``)。"""
    try:
        task, created = tasks.create_task(
            conn, body.material_id, case_id=body.case_id,
            created_by=str(current_user(request).get("username") or ""), trigger=body.trigger,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"task": task, "created": created}


@router.post("/tasks/{task_id}/cancel")
def cancel_task(task_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    try:
        return {"task": tasks.cancel(conn, task_id)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/tasks/{task_id}/run")
def run_task(
    task_id: int,
    timeout: int | None = Query(
        None, ge=120, le=7200,
        description="本次执行的时间上限(秒); 省略则按目标类型自动选"
                    "(自带靶场 15 分钟 / CTF 20 / 包 30 / 源站项目 45)",
    ),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """真的按 spec 跑一遍。**后台线程执行**, 立刻返回。

    三道前置检查都在这里挡住, 不让"没有 spec 的任务"白开一个会话:

    - 已是终态 → 400(要重跑得调 ``POST /tasks/{id}/rerun`` 新开一行, 否则证据与结论对不上);
    - 没有 steps → 400(先调 ``POST /tasks/{id}/spec``);
    - 已有执行线程 → 200 + ``started=false``(不重起, 不双跑)。
    """
    task = _must_get(conn, task_id)
    if task["status"] in tasks.TERMINAL_STATES:
        raise HTTPException(
            status_code=400,
            detail=(
                f"任务 {task_id} 已是终态 {task['status']}, 不能重跑;"
                f" 要再跑一遍请 POST /api/writeup-repro/tasks/{task_id}/rerun"
            ),
        )
    if not (task.get("spec_json") or {}).get("steps"):
        raise HTTPException(status_code=400, detail="任务还没有可执行的 spec, 先调 POST /tasks/{id}/spec")
    started = executor.start_task(task_id, timeout=timeout)
    latest = tasks.get_task(conn, task_id) or task
    return {
        "started": started,
        "reason": "" if started else "已有执行线程在跑, 不重复启动",
        "task": latest,
    }


@router.post("/tasks/{task_id}/rerun")
def rerun_task(
    request: Request,
    task_id: int,
    start: bool = Query(True, description="建完直接开跑(新行带着上一遍的 spec)"),
    timeout: int | None = Query(
        None, ge=120, le=7200,
        description="省略则按目标类型自动选预算; 显式传入则以此为准"),
    recipe_hint: bool = Query(True, description="本次是否注入同类 recipe(A/B 实验的对照组用 false)"),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """重跑一条**终态**任务: 新开 ``attempt+1`` 一行, 上一行(含它的证据与结论)原样保留。

    为什么重跑要新建行而不是重置状态: 会话跑完就 404(opencode 不留 transcript), 重置会把
    唯一一次真实执行的记录冲掉; 而"上一遍判 partial、这一遍判 success"本身就是要留的事实。
    """
    try:
        created = tasks.rerun(
            conn, task_id, created_by=str(current_user(request).get("username") or ""),
            recipe_hint=recipe_hint,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    started = False
    reason = ""
    if start:
        if (created.get("spec_json") or {}).get("steps"):
            started = executor.start_task(int(created["id"]), timeout=timeout)
            reason = "" if started else "已有执行线程在跑, 不重复启动"
        else:
            reason = "上一遍没有 spec, 新行是 pending: 先调 /spec 再 /run"
        created = tasks.get_task(conn, int(created["id"])) or created
    return {"task": created, "rerun_of": task_id, "started": started, "reason": reason}


@router.post("/tasks/{task_id}/stop")
def stop_task(task_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """停止执行。只置进程内的停止标志, 线程在下一个心跳点退出并落 ``cancelled``。"""
    _must_get(conn, task_id)
    signalled = executor.stop_task(task_id)
    return {
        "signalled": signalled,
        "reason": "" if signalled else "进程内没有这条任务的执行线程(可能已结束, 或进程重启过)",
    }


@router.post("/tasks/{task_id}/transition")
def transition_task(
    task_id: int,
    body: TransitionBody,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """状态机迁移。非法迁移 / verdict 与归因配错 → 400, 绝不静默写进去。"""
    fields = {
        key: value for key, value in {
            "container_name": body.container_name,
            "session_id": body.session_id,
            "log": body.log,
            "duration_seconds": body.duration_seconds,
            "tool_calls": body.tool_calls,
            "review_verdict": body.review_verdict,
            "review_reason": body.review_reason,
            "recipe_id": body.recipe_id,
            "evidence": body.evidence,
            "recipe": body.recipe,
        }.items() if value is not None
    }
    try:
        task = tasks.transition(
            conn, task_id, body.to_state,
            verdict=body.verdict, failure_reason=body.failure_reason, **fields,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"task": task}


# ---------------------------------------------------------------- spec

def _generate_and_store(conn: sqlite3.Connection, task: dict[str, Any]) -> dict[str, Any]:
    """生成 spec → 校验 → 按校验结论落库。三条出路各自不同, 见模块 docstring。

    模型不可用/返回不成形时**抛 503/502 且一行不写** —— 用一次网关抖动去判
    "原文不可复现", 就是把我们的故障记成作者的问题。
    """
    material = _material(conn, int(task["material_id"]))
    if material is None:
        raise HTTPException(status_code=404, detail=f"素材 {task['material_id']} 不存在")
    candidate = store.get_candidate(conn, int(task["material_id"]))
    outcome = spec_module.generate_spec(material, candidate)
    if outcome["status"] == "no_model":
        raise HTTPException(status_code=503, detail="没有可用的模型(当前是本地规则降级模式)")
    if outcome["status"] != "success":
        raise HTTPException(status_code=502, detail=f"spec 生成失败: {outcome.get('reason', '未知原因')}")

    check = spec_module.verify_spec(
        outcome["spec"], outcome["text"], title=outcome["title"], candidate=candidate or {},
    )
    if check.verdict == "invalid":
        # 模型说"文章写得够", 却给不出能对上的引用 —— **分不清是它抄错还是原文没写**。
        # 冒烟实测同一条素材两次结果不同(第一次抄漏一截, 第二次一字不差), 所以这里不下结论:
        # 计一次失败, 下一轮重试; 连着几次都建不出来才收成 spec_failed(我们的问题)。
        attempts = tasks.bump_spec_attempt(conn, int(task["id"]))
        if attempts >= tasks.MAX_SPEC_ATTEMPTS:
            return tasks.transition(
                conn, int(task["id"]), "spec_failed",
                log=f"连续 {attempts} 次没能建出可核对的 spec: {check.reason}",
            )
        raise HTTPException(status_code=502, detail=f"spec 不成形, 已丢弃(第 {attempts} 次, 下一轮重试): {check.reason}")
    if check.verdict == "article_incomplete":
        # 模型明确说原文没写清 —— 这是**结论**(作者的问题), 不重试。
        return tasks.transition(
            conn, int(task["id"]), "cannot_repro", failure_reason="article_incomplete",
            log=check.reason,
        )
    return tasks.set_spec(conn, int(task["id"]), check.spec, source="llm", notes=list(check.notes))


@router.post("/tasks/{task_id}/spec")
def generate_task_spec(task_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    task = _must_get(conn, task_id)
    if task["status"] in tasks.TERMINAL_STATES:
        raise HTTPException(status_code=400, detail=f"任务 {task_id} 已是终态 {task['status']}")
    return {"task": _generate_and_store(conn, task)}


@router.patch("/tasks/{task_id}/spec")
def update_task_spec(
    task_id: int,
    body: SpecBody,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """人工改 spec。``strict=False``: 引用对不上只记 note, 不拿 substring 检查否掉人。

    但**结构错误**(命令是占位符、成功信号判不了)仍然 400 —— 那种 spec 进了执行器
    也只会产生一次无法解释的失败。
    """
    task = _must_get(conn, task_id)
    if task["status"] in tasks.TERMINAL_STATES:
        raise HTTPException(status_code=400, detail=f"任务 {task_id} 已是终态 {task['status']}")
    material = _material(conn, int(task["material_id"]))
    if material is None:
        raise HTTPException(status_code=404, detail=f"素材 {task['material_id']} 不存在")
    candidate = store.get_candidate(conn, int(task["material_id"])) or {}
    check = spec_module.verify_spec(
        body.spec, material["cleaned_text"], title=material["title"],
        candidate=candidate, strict=False,
    )
    if check.verdict != "ok":
        raise HTTPException(status_code=400, detail=f"spec 不合规: {check.reason}")
    return {"task": tasks.set_spec(conn, task_id, check.spec, source="human", notes=list(check.notes))}


# ---------------------------------------------------------------- 报告(T4.3)

@router.get("/tasks/{task_id}/report")
def get_task_report(
    task_id: int,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """八节复现报告。没生成过 → 404(执行器会自动生成; 模型网关故障那阵子会是 404)。"""
    _must_get(conn, task_id)
    report = report_module.get_report(conn, task_id)
    if report is None:
        raise HTTPException(
            status_code=404,
            detail=f"任务 {task_id} 还没有复现报告; 调 POST /api/writeup-repro/tasks/{task_id}/report 生成",
        )
    return {"report": report}


@router.post("/tasks/{task_id}/report")
def generate_task_report(
    task_id: int,
    regenerate: bool = Query(True, description="已有报告时是否覆盖重写"),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """生成/重生成报告。**模型报错一行都不写** —— 502 之后库里仍是空, 下一轮可以重试。

    报告只在**带结论的终态**上有意义(success/partial/cannot_repro/failed/blocked);
    cancelled / spec_failed 没有 verdict, 400。
    """
    task = _must_get(conn, task_id)
    if task["status"] not in tasks.TERMINAL_STATES or task["verdict"] not in tasks.VERDICT_STATES:
        raise HTTPException(
            status_code=400,
            detail=(
                f"任务 {task_id} 当前是 {task['status']}"
                f"{('/' + task['verdict']) if task.get('verdict') else ''}, 不产出报告;"
                " 报告只给带结论的终态(success|partial|cannot_repro|failed|blocked)"
            ),
        )
    result = report_module.write_report_for_task(task_id, regenerate=regenerate, conn=conn)
    status = str(result.get("status") or "")
    if status in ("ok", "exists"):
        if status == "ok":
            # 报告换了内容, 上一版抽出来的 recipe/pattern 就不再是"这份报告的结论"了。
            # 覆盖重写 + 不合格就删旧行, 由 extract_for_task 自己保证(§13.7)。
            _reextract(conn, task_id)
        return {"status": status, "report": result.get("report") or {}}
    if status == "no_model":
        raise HTTPException(status_code=503, detail="没有可用的模型(当前是本地规则降级模式), 报告未生成")
    if status == "error":
        raise HTTPException(status_code=502, detail=f"报告生成失败, 库里未写入: {result.get('reason', '')}")
    raise HTTPException(status_code=400, detail=str(result.get("reason") or status))


def _reextract(conn: sqlite3.Connection, task_id: int) -> dict[str, Any] | None:
    """重生成报告后同步固化产物。失败**不回滚报告** —— 报告是主产物, 产物是衍生品。"""
    try:
        return recipes_module.extract_for_task(task_id, regenerate=True, conn=conn)
    except Exception:  # noqa: BLE001 - 衍生品失败不该让"报告已生成"变成 500
        return None


# ---------------------------------------------------------------- 固化产物(T5.1)

@router.get("/recipes")
def list_recipes(
    fingerprint: str | None = Query(None, description='如 lang:python / surface:rce / gen:generic'),
    degraded: bool | None = Query(None, description="true 只看降级的(来自 partial)"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """"这一类怎么跑"。只从 ``success``(及降级标出的 ``partial``)抽出来。"""
    items, total = recipes_module.list_recipes(
        conn, fingerprint=fingerprint, degraded=degraded, limit=limit, offset=offset,
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/patterns")
def list_patterns(
    fingerprint: str | None = Query(None, description='如 lang:java / surface:deserialization'),
    generalization: str | None = Query(None, description="framework|language|generic"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """“这一类怎么找”。门槛是**第 6 节通过校验**, 与复现成没成无关。"""
    if generalization and generalization not in recipes_module.GENERALIZATIONS:
        raise HTTPException(
            status_code=400,
            detail=f"未知泛化边界 {generalization!r}; 可选: {', '.join(recipes_module.GENERALIZATIONS)}",
        )
    items, total = recipes_module.list_patterns(
        conn, fingerprint=fingerprint, generalization=generalization, limit=limit, offset=offset,
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/tasks/{task_id}/products")
def task_products(task_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """这条任务当前存着的 recipe / pattern。

    列表只给"有没有"(``products`` 三个布尔), 正文在这里取 —— 抽出来的命令可能有几十条,
    把它们塞进列表响应就是重复第 3 节「列表恒 SELECT *」那次的老路。
    """
    _must_get(conn, task_id)
    return recipes_module.products_for_task(conn, task_id)


@router.get("/tasks/{task_id}/skill")
def task_skill_export(task_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """这条任务会导出成哪些 skill 文件(渲染好的 markdown)。

    为什么由后端渲染, 而不是页面自己拼: 「产物」页显示的内容与磁盘上的
    ``references/verified/*.md`` 必须是**同一串字符**, 否则两边一改就各说各话。
    同步脚本也调同一份 ``skill_export``, 所以页面预览 = 真实文件。

    ``files`` 为空是正常结果(没有报告 / 第 7 节没过闸门), 用 ``note`` 说明原因,
    不报错 —— "没东西可导出"是结论, 不是故障。
    """
    _must_get(conn, task_id)
    return skill_module.task_export(conn, task_id)


@router.post("/tasks/{task_id}/extract")
def extract_task_products(
    task_id: int,
    regenerate: bool = Query(True, description="已有产物时是否覆盖重抽"),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """手动抽 recipe + pattern。报告不存在 → 404; 报告在但抽不出东西 → 200 + ``reasons``。

    **抽不出来不是错误**: ``failed``/``blocked`` 没有可复用的执行路径, 第 7 节没过校验也没有
    可入库的规律 —— 那是事实, 用 200 把原因说清, 不伪装成接口故障。
    """
    task = _must_get(conn, task_id)
    if report_module.get_report(conn, task_id) is None:
        raise HTTPException(
            status_code=404,
            detail=f"任务 {task_id} 还没有复现报告; 先 POST /tasks/{task_id}/report",
        )
    if task["status"] not in tasks.TERMINAL_STATES:
        raise HTTPException(status_code=400, detail=f"任务 {task_id} 当前是 {task['status']}, 还没终结")
    result = recipes_module.extract_for_task(task_id, regenerate=regenerate, conn=conn)
    status = str(result.get("status") or "")
    if status in ("ok", "exists", "no_products"):
        return result
    raise HTTPException(status_code=400, detail=str(result.get("reason") or status))
