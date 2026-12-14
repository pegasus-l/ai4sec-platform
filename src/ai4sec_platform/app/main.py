from __future__ import annotations

import asyncio
import os
import re
import threading
import urllib.parse
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware
from starlette.background import BackgroundTask

from ai4sec_platform.app.api.router import api_router
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from ai4sec_platform.app.middleware import ASISSessionMiddleware
from ai4sec_platform.core.env import load_env_file
# 每晚定时跑批用的 keyword profile(2026-10-16):此前这个字面量在这里硬编码、页面又各自
# 猜一份,两边会漂。现在定义在 domains/vulnerabilities/manual_keywords.py,只此一处。
from ai4sec_platform.domains.vulnerabilities.manual_keywords import NIGHTLY_PROFILE

load_env_file()

PROJECT_ROOT = Path(__file__).resolve().parents[3]
FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"



_pipeline_lock = threading.Lock()

# ─── 复现 Web 服务反代: 用户从平台(/repro-web/*)打开复现容器里 agent 启动的 Web 界面 ───
# 链路: 用户 → 8091(ASIS) → /insights/ rewrite → ai4sec:8100 → /repro-web/{path} → repro:8080/{path}
REPRO_WEB_UPSTREAM = os.environ.get("REPRO_WEB_UPSTREAM", "http://repro:8080")
# ASIS 把 /insights/* rewrite 过来, 子路径前缀固定为 /insights/repro-web
REPRO_WEB_PREFIX = os.environ.get("REPRO_WEB_PREFIX", "/insights/repro-web")

# HTML 子路径适配: 很多 agent 启动的 SPA 用 root-absolute(/mail,/thread/x) 或相对(./static/...) 路径,
# 在 /insights/repro-web/ 子路径下会 404。这里注入 <base> 处理相对路径, 再给 root-absolute href/src 加前缀。
_REPRO_WEB_BASE_TAG = re.compile(r"<base\b", re.IGNORECASE)
_REPRO_WEB_HEAD = re.compile(r"<head[^>]*>", re.IGNORECASE)
# (href|src|action|data-src)="/xxx" → 加前缀; 跳过已带前缀(/insights/)、协议相对(//)、外部协议(http: 等)
# 注意组1只含 "attr=", 组2是引号; \1\2 拼回 "attr=quote/prefix/..."
_REPRO_WEB_ROOT_ATTR = re.compile(
    r"(\b(?:href|src|action|data-src)=)([\"'])/(?!/|insights/|[A-Za-z][A-Za-z0-9+.\-]*:)",
    re.IGNORECASE,
)


def _web_prefix(x_pathname: str | None, app_path: str) -> str:
    """从 ASIS middleware 写入的 x-pathname(原始路径)推导子路径前缀。

    例: x-pathname=/insights/repro-web/appwin.js, app_path=appwin.js → /insights/repro-web
         x-pathname=/insights/repro-web,        app_path=""          → /insights/repro-web
    """
    if not x_pathname:
        return REPRO_WEB_PREFIX
    prefix = x_pathname
    if app_path and prefix.endswith("/" + app_path):
        prefix = prefix[: -len(app_path) - 1]
    prefix = prefix.rstrip("/")
    if len(prefix.split("/")) >= 2:
        return prefix
    return REPRO_WEB_PREFIX


def _rewrite_web_html(html: str, prefix: str) -> str:
    """给 HTML 页面注入 <base href="{prefix}/"> 并把 root-absolute 链接改写成子路径, 返回改写结果。"""
    if not prefix:
        return html
    # 先改写 root-absolute 链接, 再注入 <base>: 若先注入 base, 注入的 href="/{prefix}/" 会被
    # root-attr 正则再次命中而二次加前缀(直连 /repro-web 时 base 变成 /repro-web/repro-web/, 静态资源全 404)。
    html = _REPRO_WEB_ROOT_ATTR.sub(rf"\1\2{prefix}/", html)
    if not _REPRO_WEB_BASE_TAG.search(html):
        base_tag = f'<base href="{prefix}/">'
        m = _REPRO_WEB_HEAD.search(html)
        html = html[: m.end()] + base_tag + html[m.end():] if m else base_tag + html
    return html


async def repro_web_proxy(request: Request):
    """把 /repro-web/{path} 转发到 repro 容器内 agent 启动的 Web 服务(默认 repro nginx 8080)。

    - /repro-web/task/{id}/...: 多服务分发路径。repro 容器内 nginx 总机按 /task/{id}/ 分发到各任务
      独立端口并已做子路径改写(注入 <base> + 根绝对路径加前缀), 这里【不】再改 HTML, 原样透传。
    - /repro-web/...(旧单服务): 仍由本层做 HTML 子路径适配(注入 <base> + root-absolute 链接加前缀)。
    非 HTML 一律按原样流式透传。
    """
    app = request.app
    client = getattr(app.state, "repro_web_client", None)
    if client is None:
        client = httpx.AsyncClient(timeout=None, follow_redirects=False)
        app.state.repro_web_client = client
    path = request.path_params.get("path", "")
    url = f"{REPRO_WEB_UPSTREAM}/{path}"
    if request.url.query:
        url += f"?{request.url.query}"
    # 转发请求头(去掉 hop-by-hop), 按原文回传响应头; 不用 gzip 以便流式逐块转发
    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in ("host", "content-length", "connection", "accept-encoding")
    }
    headers["accept-encoding"] = "identity"
    body = await request.body()
    try:
        req = client.build_request(request.method, url, headers=headers, content=body)
        resp = await client.send(req, stream=True)
    except Exception as e:  # noqa: BLE001 - 上游不可达给友好错误
        return JSONResponse({"detail": f"repro web upstream unreachable: {e}"}, status_code=502)
    resp_headers = {
        k: v for k, v in resp.headers.items()
        if k.lower() not in ("content-length", "transfer-encoding", "connection")
    }
    status = resp.status_code
    ctype = (resp.headers.get("content-type") or "").lower()
    # 多服务分发路径(/task/{id} 或 /task/{id}/...)的 HTML 已由 repro 内 nginx sub_filter 改写, 此处不重复处理。
    # 注意 ASIS 会把带斜杠目录 308 剥成无斜杠(/task/17), nginx 精确 location 兜底分发, 这里要一并识别。
    is_task_path = bool(re.match(r"^task/\d+(/|$)", path))
    # 仅 GET 成功响应的 text/html 才做子路径适配; 其余(静态资源/接口/错误页)按原文透传
    if not is_task_path and "text/html" in ctype and "json" not in ctype and status < 400 and request.method in ("GET", "HEAD"):
        try:
            data = await resp.aread()
        finally:
            await resp.aclose()
        if data:
            # ASIS 走 /insights/* 时由 middleware 注入 x-pathname; 直连 /repro-web/* 时用请求路径兜底,
            # 否则 base href 会错指向 /insights/repro-web 导致静态资源 404 / MIME 拒绝(实测页面空白)。
            prefix = _web_prefix(request.headers.get("x-pathname") or request.url.path, path)
            text = data.decode("utf-8", errors="replace")
            rewritten = _rewrite_web_html(text, prefix)
            if rewritten != text:
                data = rewritten.encode("utf-8")
            resp_headers["content-length"] = str(len(data))
            return StreamingResponse(iter([data]), status_code=status, headers=resp_headers)
    return StreamingResponse(
        resp.aiter_raw(),
        status_code=status,
        headers=resp_headers,
        background=BackgroundTask(resp.aclose),
    )


async def repro_web_ws_proxy(websocket: WebSocket) -> None:
    """WebSocket 反代: 浏览器 /repro-web/{path} → repro 容器 8080。

    httpx 无法转发 WS 升级(实测 /repro-web/_stcore/stream 只回 200, Streamlit 页面空白根因),
    这里用 websockets 客户端做双向隧道, 浏览器 → ai4sec → repro 容器 全链路 101。
    """
    import websockets
    from websockets.exceptions import ConnectionClosed

    path = websocket.path_params.get("path", "")
    base = REPRO_WEB_UPSTREAM.replace("http://", "ws://").replace("https://", "wss://")
    url = f"{base}/{path}"
    if websocket.query_params:
        url += "?" + urllib.parse.urlencode(list(websocket.query_params.items()))
    extra_headers = None
    cookie = websocket.headers.get("cookie")
    if cookie:
        extra_headers = {"Cookie": cookie}
    client_subprotocols = list(websocket.scope.get("subprotocols") or [])
    try:
        await websocket.accept(subprotocol=client_subprotocols[0] if client_subprotocols else None)
    except Exception:  # noqa: BLE001 - 客户端先断开则直接放弃
        return

    try:
        async with websockets.connect(
            url, additional_headers=extra_headers, subprotocols=client_subprotocols or None
        ) as upstream:
            async def pump_upstream() -> None:
                """repro 容器 → 浏览器。"""
                try:
                    while True:
                        msg = await upstream.recv()
                        if isinstance(msg, str):
                            await websocket.send_text(msg)
                        else:
                            await websocket.send_bytes(msg)
                except ConnectionClosed:
                    pass
                except Exception:  # noqa: BLE001
                    pass

            async def pump_client() -> None:
                """浏览器 → repro 容器。"""
                try:
                    while True:
                        data = await websocket.receive()
                        if data["type"] == "websocket.disconnect":
                            break
                        msg = data.get("text") or data.get("bytes")
                        if msg is not None:
                            await upstream.send(msg)
                except Exception:  # noqa: BLE001
                    pass

            await asyncio.gather(pump_upstream(), pump_client())
    except Exception:  # noqa: BLE001 - 上游连不上/中途断开给浏览器干净关闭
        try:
            await websocket.close(code=1011)
        except Exception:  # noqa: BLE001
            pass


# 全局锁被长时间占用时的兜底(vuln 22:00 起跑可占 5-6h)。日更任务错过即当日无数据,
# 不能直接 skip —— 排队延迟重试直到锁释放或达上限。capability(15min 高频)不排队,
# 跳一轮下一轮自然补, 避免重试链堆积。
_PIPELINE_RETRY_WHITELIST = {
    "threats.huawei_full_migration_pipeline",
    "vulnerabilities.full_knowledge_discovery_pipeline",
    # 模式合成(2026-10-10 起挂每日 03:30):它必须排在漏洞跑批**之后** —— 跑批要 5-6h,
    # 03:30 时通常还占着锁。加进白名单就等于"锁一空就跑",不需要另造链式触发
    # (代码里没有 on_complete/chain 这类原语,硬链接要凭空造)。
    "vulnerabilities.pattern_synthesis_pipeline",
    # 案例采集(2026-10-19,P3)排 04:00:此时夜跑批通常刚结束,但超长夜仍会占锁,
    # 与模式合成同理 —— 加进白名单 = "锁一空就跑",不需要另造链式触发。
    "vulnerabilities.case_ingest_pipeline",
    # 项目自有源(2026-10-20,P5b)排 04:30:04:00 的主链路实测常跑到半小时以上,
    # 与上面两条同理 —— 抢不到锁就每 10 分钟重入,名义时刻只是起点。
    "vulnerabilities.project_buglist_pipeline",
    # writeup 专源(2026-12-14): 与上面三条同理, 名义 06:00, 实际"锁一空就跑"。
    "vulnerabilities.writeup_feed_pipeline",
}
_PIPELINE_RETRY_DELAY_SECONDS = 10 * 60
_PIPELINE_RETRY_MAX = 24  # 10min x 24 = 4h 重试窗口, 仍无锁则放弃当日

def _run_pipeline_job(pipeline_name: str, params: dict | None = None) -> None:
    acquired = _pipeline_lock.acquire(timeout=600)
    if not acquired:
        retry = (params or {}).get('_retry', 0)
        if pipeline_name in _PIPELINE_RETRY_WHITELIST and retry < _PIPELINE_RETRY_MAX:
            print(f'[scheduler] {pipeline_name}: lock busy -> retry {retry + 1}/{_PIPELINE_RETRY_MAX} in {_PIPELINE_RETRY_DELAY_SECONDS // 60}min', flush=True)
            t = threading.Timer(
                _PIPELINE_RETRY_DELAY_SECONDS,
                _run_pipeline_job,
                args=[pipeline_name],
                kwargs={"params": {**(params or {}), "_retry": retry + 1}},
            )
            t.daemon = True
            t.start()
        else:
            print(f'[scheduler] {pipeline_name}: skipped (another pipeline running)', flush=True)
        return
    try:
        # 剥掉内部重试标记, 不污染下游 pipeline 参数
        if params and "_retry" in params:
            params = {k: v for k, v in params.items() if k != "_retry"}
        # DB 级防重: 线程锁随进程崩溃/重启释放后, 旧 run 的 DB 行仍是 running 僵尸,
        # 不能只靠内存锁判断"是否在跑"。启动前查同 pipeline 是否有存活 run, 有则跳过。
        from ai4sec_platform.core.config import load_settings
        from ai4sec_platform.db.session import connect
        with connect(load_settings()) as conn:
            existing = conn.execute(
                "SELECT run_id FROM pipeline_runs WHERE pipeline_name=? AND status IN ('queued','running') LIMIT 1",
                (pipeline_name,),
            ).fetchone()
        if existing:
            print(f'[scheduler] {pipeline_name}: skipped (DB active run {existing["run_id"]})', flush=True)
            return
        from ai4sec_platform.pipelines.runner import PipelineRunner
        r = PipelineRunner()
        result = r.run(pipeline_name, params=params or {})
        status = result.get('status', 'unknown')
        print(f'[scheduler] {pipeline_name}: {status}', flush=True)
    except Exception as e:
        print(f'[scheduler] {pipeline_name} error: {e}', flush=True)
    finally:
        _pipeline_lock.release()


def create_app() -> FastAPI:
    app = FastAPI(title="AI4SEC Platform", version="0.1.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(
        ASISSessionMiddleware,
        secret=os.environ.get("SEC_AI_SESSION_SECRET", ""),
    )
    # 响应压缩(2026-09-15): 能力库 /items 一条就是 19MB 裸 JSON, 经隧道要 7s。后 add = 更外层,
    # 放在最外层把所有内层响应压掉; Starlette 默认排除 text/event-stream, 且 SSE 那条路自己在
    # header 写死 Content-Encoding: identity(见 api/capabilities.py), GZipResponder 见既有
    # content-encoding 会整体 bypass, 实时日志流不受影响。
    app.add_middleware(
        GZipMiddleware,
        minimum_size=1024,
        compresslevel=5,
    )
    app.include_router(api_router)
    # 复现 Web 服务反代(必须注册在 catch-all /{path:path} 之前)
    # 无斜杠 /repro-web 和带斜杠 /repro-web/ 都匹配: ASIS rewrite 会产生无斜杠路径, 不能让它落到 catch-all
    app.add_api_route(
        "/repro-web",
        repro_web_proxy,
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    app.add_api_route(
        "/repro-web/{path:path}",
        repro_web_proxy,
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    # WS 反代(与 HTTP 反代同路径, uvicorn 按 Upgrade 分派): Streamlit 等 Web 界面的 _stcore/stream
    app.add_api_websocket_route("/repro-web", repro_web_ws_proxy)
    app.add_api_websocket_route("/repro-web/{path:path}", repro_web_ws_proxy)
    if (FRONTEND_DIST / "assets").exists():
        app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(FRONTEND_DIST / "index.html", headers={"Cache-Control": "no-store"})

    @app.get("/{path:path}", include_in_schema=False)
    def frontend_fallback(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API route not found")
        target = FRONTEND_DIST / path
        if target.exists() and target.is_file():
            return FileResponse(target)
        return FileResponse(FRONTEND_DIST / "index.html", headers={"Cache-Control": "no-store"})

    def _reap_repro_tasks():
        # 周期性看门狗: 回收僵尸复现任务(线程已死/超时未完成, 状态卡 running 的孤儿)。
        # 容器重启遗留 + runner 中途崩溃都靠它兜底, 否则任务永远显示"复现中"。
        try:
            from ai4sec_platform.pipelines.steps.repro import reap_stale_repro_tasks
            n = reap_stale_repro_tasks()
            if n:
                print(f'[repro-reap] {n} stale repro task(s) reaped', flush=True)
        except Exception as e:  # noqa: BLE001 - 回收失败不阻断调度器
            print(f'[repro-reap] error: {e}', flush=True)

    def _reap_zombies():
        # 周期看门狗: 回收浏览器/驱动类僵尸子进程。本容器 PID 1 就是平台自己(无 tini),
        # 浏览器子进程正常退出后没人收尸,会一直占着 cgroup pids 名额 → 攒满后
        # 威胁跑批 can't start new thread、docker exec 起不来。见 proc_reaper 模块说明。
        try:
            from ai4sec_platform.proc_reaper import reap_and_report
            report = reap_and_report()
            if report.get("reaped"):
                print(f"[zombie-reap] reaped {report['reaped']} zombie browser process(es); "
                      f"zombies left={report['zombies']} pids={report['pids_current']}/{report['pids_max']}", flush=True)
        except Exception as e:  # noqa: BLE001 - 回收失败不阻断调度器
            print(f'[zombie-reap] error: {e}', flush=True)

    def _trim_memory():
        # 周期内存看门狗: 把已释放的堆顶还给 OS。Python 释放大对象后, glibc 的非主 arena 堆
        # 常把空位攥在手里不还给内核(RSS 只涨不跌)。2026-10-13 那次 uvicorn 吃到 9.41GB 被
        # 宿主全局 OOM 杀掉, 取证结果是进程里约 50 个 64MB 对齐的 arena 堆、且没有任何活对象
        # 引用它们 —— 即碎片而非泄漏。malloc_trim(0) 正是把"连成片的空堆顶"交还内核。
        # 返回值本身就是诊断: 1=确实还了内存(碎片确认), 0=没得还(说明有活对象仍被引用)。
        try:
            import ctypes
            libc = ctypes.CDLL("libc.so.6")
            libc.malloc_trim.argtypes = [ctypes.c_size_t]
            libc.malloc_trim.restype = ctypes.c_int
            released = libc.malloc_trim(0)
            if released:
                print("[mem-trim] released free heap back to OS", flush=True)
        except Exception as e:  # noqa: BLE001 - 回收失败不阻断调度器
            print(f'[mem-trim] error: {e}', flush=True)

    def _reap_stale_pipeline_runs():
        # 周期看门狗: 回收悬挂的 pipeline_run(心跳停滞/超时未完成, 状态卡 running 的僵尸)。
        # 与启动时的 recover_orphaned_pipeline_runs 互补: 后者清重启遗留, 前者清运行中挂死。
        try:
            from ai4sec_platform.pipelines.recovery import reap_stale_pipeline_runs
            n = reap_stale_pipeline_runs()
            if n:
                print(f'[pipeline-reap] {n} stale pipeline run(s) reaped', flush=True)
        except Exception as e:  # noqa: BLE001 - 回收失败不阻断调度器
            print(f'[pipeline-reap] error: {e}', flush=True)

    # APScheduler: pipeline scheduling
    scheduler = BackgroundScheduler(timezone="Asia/Shanghai", daemon=True)
    scheduler.add_job(_run_pipeline_job, IntervalTrigger(minutes=15), args=['capabilities.from_news_pipeline'], id='cap', name='capability(15min)', replace_existing=True)
    scheduler.add_job(_run_pipeline_job, CronTrigger(hour=5, minute=0, timezone="Asia/Shanghai"), args=['threats.huawei_full_migration_pipeline'], id='threat', name='threat(daily 05:00)', replace_existing=True)
    scheduler.add_job(_run_pipeline_job, CronTrigger(hour=22, minute=0, timezone="Asia/Shanghai"), args=['vulnerabilities.full_knowledge_discovery_pipeline', {'keyword_profile': NIGHTLY_PROFILE, 'skip_existing_urls': True}], id='vuln', name='vuln(daily 22:00)', replace_existing=True)
    # 模式合成(2026-10-10 新增)。此前它**只跑过一次**(2026-08-26,当时 157 条知识,
    # 归纳出 28 个模式覆盖 66%),此后知识涨到 384,模式库一次都没更新,覆盖率掉到 27%。
    # 定在 03:30 是"抢跑批交出的锁":正常夜跑批 02:42 结束,直接开跑(约 10 分钟,05:00
    # 威胁任务前收尾);超长夜则每 10 分钟重试、锁一释放就跑(见 _PIPELINE_RETRY_WHITELIST)。
    # 排在 05:00 而非更晚,是为了给威胁任务留出它自己的重试窗口。
    scheduler.add_job(_run_pipeline_job, CronTrigger(hour=3, minute=30, timezone="Asia/Shanghai"), args=['vulnerabilities.pattern_synthesis_pipeline', {'limit': 120}], id='vuln-pattern', name='vuln-pattern(daily 03:30)', replace_existing=True)
    # 案例采集(2026-10-19 新增,P3)。04:00 是为了排在 03:30 模式合成之后、05:00 威胁任务之前:
    # 它不依赖模式合成,但要避开夜跑批的尾巴 —— 那次跑批北京 22:00 起,实测能占锁到 05:41。
    # 所以真正的保障不是 04:00 这个时刻,而是 _PIPELINE_RETRY_WHITELIST 的「锁忙每 10 分钟重入」。
    # 口径:CVSS ≥ 7.0(2026-10-19 实测日均 378 条,补丁可得率 15%,全收只有 5%)。
    scheduler.add_job(_run_pipeline_job, CronTrigger(hour=4, minute=0, timezone="Asia/Shanghai"), args=['vulnerabilities.case_ingest_pipeline', {'min_cvss': 7.0}], id='vuln-case-ingest', name='vuln-case-ingest(daily 04:00)', replace_existing=True)
    # 项目自有源(2026-10-20 新增,P5b)。04:30 是名义时刻:04:00 的主链路常跑到更晚,
    # 真正的保障同样是白名单的「锁忙每 10 分钟重入」。排独立 pipeline 而不是并进主链路,
    # 是因为它逐项目打第三方页面(慢、可能限流),失败只影响项目关联。
    scheduler.add_job(_run_pipeline_job, CronTrigger(hour=4, minute=30, timezone="Asia/Shanghai"), args=['vulnerabilities.project_buglist_pipeline', {}], id='vuln-project-sources', name='vuln-project-sources(daily 04:30)', replace_existing=True)
    # writeup 专源(2026-12-14): 06:00 起跑, 与 04:00/04:30 的两条错开; 抢不到锁就按白名单每
    # 10 分钟重入(夜跑批实测能占到 05:41)。
    scheduler.add_job(_run_pipeline_job, CronTrigger(hour=6, minute=0, timezone="Asia/Shanghai"), args=['vulnerabilities.writeup_feed_pipeline', {}], id='vuln-writeup-feeds', name='vuln-writeup-feeds(daily 06:00)', replace_existing=True)
    scheduler.add_job(_reap_repro_tasks, IntervalTrigger(minutes=5), id='repro-reap', name='repro-watchdog(5min)', replace_existing=True)
    scheduler.add_job(_reap_stale_pipeline_runs, IntervalTrigger(minutes=5), id='pipeline-reap', name='pipeline-watchdog(5min)', replace_existing=True)
    # 僵尸回收(60s):浏览器子进程正常退出却没人 wait,会一直占着容器的 pids 名额,
    # 攒几天顶死 pids.max → 威胁跑批 can't start new thread、docker exec 起不来进程。
    # 详见 ai4sec_platform/proc_reaper.py 的实测记录。
    scheduler.add_job(_reap_zombies, IntervalTrigger(seconds=60), id='zombie-reap', name='zombie-reap(60s)', replace_existing=True)
    # 内存回收(30min): 与僵尸回收同类的看门狗, 30 分钟一次开销可忽略(一次系统调用)。
    # 详见 _trim_memory 上方说明; 它只把"已经没人引用"的堆顶交还内核, 不会动活对象。
    # 启动时 MALLOC_ARENA_MAX=2(见 start-api.sh)从源头减少 arena 数量, 两者配合使用。
    scheduler.add_job(_trim_memory, IntervalTrigger(minutes=30), id='mem-trim', name='mem-trim(30min)', replace_existing=True)

    @app.on_event('startup')
    def _start_scheduler():
        scheduler.start()
        # 容器重建/重启会把在跑的复现 runner 线程杀死(任务卡 running/queued), 而 serve 端 agent
        # 会继续跑并烧 token(实测 task 13: runner 死于容器 recreate, agent 白烧 90min/$2.1)。
        # 启动时清扫孤儿任务: 抢救已产出文本→诚实判定→中止 serve 会话止损。
        try:
            from ai4sec_platform.pipelines.steps.repro import recover_orphaned_tasks
            n = recover_orphaned_tasks()
            print(f'[repro-recover] {n} orphaned repro task(s) recovered', flush=True)
        except Exception as e:  # noqa: BLE001 - 清扫失败不影响启动
            print(f'[repro-recover] error: {e}', flush=True)
        # writeup 复现的执行线程同样随进程消亡。这里先扫一遍: 进程内没有活线程的 running 行
        # 按已产出的会话证据收尾(并中止 serve 会话止损), 不留在"执行中"。
        try:
            from ai4sec_platform.domains.capabilities.writeup_repro.executor import (
                recover_orphaned_tasks as recover_orphaned_writeup_tasks,
            )
            n = recover_orphaned_writeup_tasks()
            print(f'[writeup-recover] {n} orphaned writeup task(s) recovered', flush=True)
        except Exception as e:  # noqa: BLE001 - 清扫失败不影响启动
            print(f'[writeup-recover] error: {e}', flush=True)
        # 容器重启会把在跑的 pipeline runner 线程杀死, DB 行卡 running(实测 14 个僵尸)。
        # 启动清扫全部翻 interrupted, 保证无 running 行在重启后存活。
        try:
            from ai4sec_platform.pipelines.recovery import recover_orphaned_pipeline_runs
            n = recover_orphaned_pipeline_runs()
            print(f'[pipeline-recover] {n} orphaned pipeline run(s) recovered', flush=True)
        except Exception as e:  # noqa: BLE001 - 清扫失败不影响启动
            print(f'[pipeline-recover] error: {e}', flush=True)
        print('[scheduler] started: ' + ', '.join(sorted(f'{job.name}' for job in scheduler.get_jobs())), flush=True)
        # 启动先扫一遍:容器上次运行攒下的浏览器僵尸在重启后不会自动消失(重启只是换了父进程)。
        try:
            from ai4sec_platform.proc_reaper import reap_and_report
            report = reap_and_report()
            print(f"[zombie-reap] startup: reaped={report.get('reaped')} zombies={report['zombies']} "
                  f"pids={report['pids_current']}/{report['pids_max']}", flush=True)
        except Exception as e:  # noqa: BLE001 - 扫不动不影响启动
            print(f'[zombie-reap] startup error: {e}', flush=True)

    @app.on_event('shutdown')
    def _stop_scheduler():
        scheduler.shutdown(wait=False)

    return app


app = create_app()
