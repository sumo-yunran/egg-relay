"""通过 Chrome DevTools Protocol 读取浏览器 Cookie。

## 为什么不用别的方式

试过三条路，只有 CDP 走得通：

| 方式 | 结果 |
|---|---|
| `document.cookie` / Tampermonkey | ✗ `__Secure-1PSID` 等是 httpOnly，读不到 |
| 直接读 `Network/Cookies` SQLite | ✗ Edge 运行时**独占锁**该文件，连共享读都被拒；`robocopy /B` 需要备份特权，普通用户没有 |
| 解密 SQLite 里的 cookie | ✗ Edge 156 启用了 **App-Bound Encryption**（`app_bound_encrypted_key`），`v20` 前缀的密文离开 Edge 进程解不开 |
| **CDP `Storage.getCookies`** | ✓ 能读 httpOnly，能读全部 cookie |

## 前提

浏览器必须带 `--remote-debugging-port=9222` 启动，且用的是**专用 profile**
（新版 Edge/Chrome 用默认 profile 时会忽略这个参数）。

用 `tools/edge-debug.ps1` 启动即可，之后在这里登录一次 AI Studio，
网关就能随时读 Cookie，不用再手动导出。

## 实测

用 headless Edge + 临时 profile 验证：

```
Storage.getCookies → 9 个 cookie
  _EDGE_S            [httpOnly] ✓
  _EDGE_V            [httpOnly] ✓
  __Secure-1PSID     [httpOnly] ✓  ← 自设的也能读到
```
"""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from typing import Any

from aistudio_api.infrastructure.utils.logger import get_logger

logger = get_logger("cdp")

DEFAULT_ENDPOINT = "http://127.0.0.1:9222"
CDP_TIMEOUT = 20.0


class CDPError(RuntimeError):
    """CDP 连接或调用失败。"""


def endpoint() -> str:
    import os

    raw = (os.getenv("AISTUDIO_CDP_ENDPOINT") or "").strip()
    return (raw or DEFAULT_ENDPOINT).rstrip("/")


def is_available(timeout: float = 3.0) -> tuple[bool, str]:
    """检查调试端口是否可连。返回 (可用, 描述)。"""
    try:
        with urllib.request.urlopen(f"{endpoint()}/json/version", timeout=timeout) as r:
            info = json.loads(r.read())
        browser = info.get("Browser") or "?"
        return True, browser
    except urllib.error.URLError as exc:
        return False, f"连不上 {endpoint()}：{exc.reason}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


async def _call(ws, method: str, params: dict[str, Any] | None, seq: int) -> dict[str, Any]:
    await ws.send(json.dumps({"id": seq, "method": method, "params": params or {}}))
    while True:
        msg = json.loads(await ws.recv())
        if msg.get("id") == seq:
            if "error" in msg:
                raise CDPError(f"{method} 失败: {msg['error']}")
            return msg.get("result") or {}


async def _read_cookies_async() -> list[dict[str, Any]]:
    try:
        import websockets
    except ImportError as exc:  # noqa: BLE001
        raise CDPError("缺少 websockets 依赖，请运行 uv sync") from exc

    with urllib.request.urlopen(f"{endpoint()}/json/version", timeout=5) as r:
        ws_url = json.loads(r.read())["webSocketDebuggerUrl"]

    async with websockets.connect(ws_url, max_size=64 * 1024 * 1024) as ws:
        result = await _call(ws, "Storage.getCookies", {}, 1)
        return result.get("cookies") or []


async def read_cookies_async(
    domains: tuple[str, ...] = ("google.com", "googleusercontent.com"),
) -> list[dict[str, Any]]:
    """异步版：读浏览器 Cookie 并过滤。FastAPI 端点里用这个。

    （不要用 ``asyncio.run()``——端点本身就跑在事件循环里，会直接报
    ``RuntimeError: asyncio.run() cannot be called from a running event loop``）
    """
    try:
        raw = await _read_cookies_async()
    except CDPError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise CDPError(f"{type(exc).__name__}: {exc}") from exc
    return _filter(raw, domains)


def read_cookies(
    domains: tuple[str, ...] = ("google.com", "googleusercontent.com"),
) -> list[dict[str, Any]]:
    """同步版：给脚本 / CLI 用。**不能在已有事件循环里调用**。"""
    try:
        raw = asyncio.run(_read_cookies_async())
    except CDPError:
        raise
    except RuntimeError as exc:
        if "running event loop" in str(exc):
            raise CDPError(
                "当前线程已有事件循环，请改用 await read_cookies_async()"
            ) from exc
        raise CDPError(f"{type(exc).__name__}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise CDPError(f"{type(exc).__name__}: {exc}") from exc
    return _filter(raw, domains)


def _domain_matches(cookie_domain: str, target_domain: str) -> bool:
    """Cookie 域名与目标域精确匹配，或是其子域（避免子串误匹配）。"""
    dom = cookie_domain.strip().lower().lstrip(".")
    target = target_domain.strip().lower().lstrip(".")
    return bool(dom and target and (dom == target or dom.endswith("." + target)))


def _filter(
    raw: list[dict[str, Any]], domains: tuple[str, ...]
) -> list[dict[str, Any]]:
    """按域名过滤 + 去重，输出 Cookie-Editor 同构格式。"""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for c in raw:
        dom = str(c.get("domain") or "").lower()
        if not any(_domain_matches(dom, d) for d in domains):
            continue
        key = f"{c.get('name')}|{c.get('domain')}|{c.get('path')}"
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "domain": c.get("domain"),
                "expirationDate": c.get("expires"),
                "hostOnly": c.get("hostOnly"),
                "httpOnly": c.get("httpOnly"),
                "name": c.get("name"),
                "path": c.get("path"),
                "sameSite": c.get("sameSite"),
                "secure": c.get("secure"),
                "session": not c.get("expires"),
                "value": c.get("value"),
            }
        )
    return out


def status() -> dict[str, Any]:
    """给前端用的状态快照。"""
    ok, detail = is_available()
    return {
        "endpoint": endpoint(),
        "available": ok,
        "detail": detail,
        "hint": (
            ""
            if ok
            else "双击 tools\\edge-debug.ps1 启动带调试端口的 Edge，在里面登录一次 aistudio.google.com"
        ),
    }
