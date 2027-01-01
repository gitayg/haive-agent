# HaiveKVM gateway HTTP/WS server (aiohttp).
#   GET  /                     web UI
#   GET  /stream               MJPEG video (reverse-proxied from ustreamer)
#   WS   /ws/hid               keyboard + mouse events -> USB HID gadget
#   GET  /api/health|/api/video|/api/media
#   POST /api/video/start|stop
#   POST /api/media/attach|eject|upload|drop
from __future__ import annotations
import hmac
import json
import os
import tempfile

import aiohttp
from aiohttp import web

from . import config, media
from .hid import HID
from .video import Video

WEB_DIR = os.environ.get("KVM_WEB_DIR", "/opt/kvm/web")


class _QuotaExceeded(Exception):
    """Raised when a media upload would push MEDIA_DIR past config.MEDIA_MAX."""


def _authed(request: web.Request) -> bool:
    if not config.AUTH_TOKEN:
        return config.AUTH_OPEN
    # The token is taken from a header (fetch/XHR) or the cookie (auto-sent for the <img> stream
    # and the HID WebSocket). It is deliberately NOT read from the query string: a ?token= lands
    # in access logs, browser history and Referer headers, leaking the credential.
    tok = (request.headers.get("X-KVM-Token")
           or request.cookies.get("kvm_token", ""))
    return hmac.compare_digest(tok.encode(), config.AUTH_TOKEN.encode())


def _media_usage() -> int:
    total = 0
    try:
        with os.scandir(config.MEDIA_DIR) as it:
            for e in it:
                try:
                    if e.is_file(follow_symlinks=False):
                        total += e.stat(follow_symlinks=False).st_size
                except OSError:
                    pass
    except OSError:
        pass
    return total


@web.middleware
async def auth_mw(request: web.Request, handler):
    # UI shell and static assets load before the token cookie is set; the stream
    # and all control endpoints are gated.
    open_paths = ("/", "/app.js", "/style.css", "/favicon.ico", "/api/health")
    if request.path in open_paths or _authed(request):
        return await handler(request)
    return web.json_response({"error": "unauthorized"}, status=401)


async def index(request):
    return web.FileResponse(os.path.join(WEB_DIR, "index.html"))


async def stream(request):
    """Reverse-proxy ustreamer's multipart MJPEG so everything is one port."""
    url = f"http://127.0.0.1:{config.USTREAMER_PORT}/stream"
    try:
        session = request.app["http"]
        async with session.get(url) as upstream:
            resp = web.StreamResponse(status=upstream.status,
                                      headers={"Content-Type": upstream.headers.get(
                                          "Content-Type", "multipart/x-mixed-replace")})
            await resp.prepare(request)
            async for chunk in upstream.content.iter_chunked(32768):
                await resp.write(chunk)
            return resp
    except aiohttp.ClientError:
        return web.Response(status=503, text="video not ready")


async def ws_hid(request):
    ws = web.WebSocketResponse(heartbeat=20)
    await ws.prepare(request)
    hid: HID = request.app["hid"]
    async for msg in ws:
        if msg.type == aiohttp.WSMsgType.TEXT:
            try:
                hid.handle(json.loads(msg.data))
            except (ValueError, KeyError):
                pass
        elif msg.type == aiohttp.WSMsgType.ERROR:
            break
    hid.kbd.release_all()
    return ws


async def signal(request):
    """Whether a picture arrives from the target, as ustreamer sees it."""
    url = f"http://127.0.0.1:{config.USTREAMER_PORT}/state"
    try:
        async with request.app["http"].get(url, timeout=aiohttp.ClientTimeout(total=1)) as r:
            return bool((await r.json())["result"]["source"]["online"])
    except (aiohttp.ClientError, TimeoutError, KeyError, TypeError, ValueError):
        return False


async def health(request):
    # Open to anyone who can reach the port, so only what the hub shows about the box.
    if not _authed(request):
        return web.json_response({"ok": True, "service": "haive-kvm", "video": {"signal": await signal(request)}})
    return web.json_response({"ok": True, "service": "haive-kvm",
                              "video": {**request.app["video"].info(), "signal": await signal(request)},
                              "media": media.status()})


async def video_info(request):
    return web.json_response(request.app["video"].info())


async def video_ctl(request):
    v: Video = request.app["video"]
    if request.match_info["action"] == "start":
        v.start()
    else:
        v.stop()
    return web.json_response(v.info())


async def media_info(request):
    return web.json_response({"status": media.status(), "library": media.list_media()})


async def media_attach(request):
    body = await request.json()
    name = body.get("name", "")
    try:
        st = media.attach_writable(name) if body.get("writable") else media.attach_iso(name)
        return web.json_response(st)
    except FileNotFoundError:
        return web.json_response({"error": "no such media"}, status=404)


async def media_eject(request):
    return web.json_response(media.eject())


async def media_upload(request):
    reader = await request.multipart()
    field = await reader.next()
    if field is None or not field.filename:
        return web.json_response({"error": "no file"}, status=400)
    budget = config.MEDIA_MAX - _media_usage()
    fd, tmp = tempfile.mkstemp(dir=config.MEDIA_DIR)
    size = 0
    try:
        with os.fdopen(fd, "wb") as f:
            while True:
                chunk = await field.read_chunk(1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                if size > budget:
                    raise _QuotaExceeded()
                f.write(chunk)
    except _QuotaExceeded:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return web.json_response({"error": "media storage full"}, status=507)
    info = media.import_upload(tmp, field.filename)
    return web.json_response({"uploaded": info, "bytes": size})


async def media_drop(request):
    """Upload one or more files into a fresh writable virtual drive, then attach."""
    reader = await request.multipart()
    tmps: list[str] = []
    budget = config.MEDIA_MAX - _media_usage()
    written = 0
    try:
        async for field in _iter_fields(reader):
            if not field.filename:
                continue
            fd, tmp = tempfile.mkstemp(dir=config.MEDIA_DIR)
            with os.fdopen(fd, "wb") as f:
                while True:
                    chunk = await field.read_chunk(1 << 20)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > budget:
                        raise _QuotaExceeded()
                    f.write(chunk)
            tmps.append(tmp)
        if not tmps:
            return web.json_response({"error": "no files"}, status=400)
        st = media.drop_files("transfer.img", tmps, size_mb=1024)
        return web.json_response(st)
    except _QuotaExceeded:
        return web.json_response({"error": "media storage full"}, status=507)
    finally:
        for t in tmps:
            try:
                os.unlink(t)
            except OSError:
                pass


async def _iter_fields(reader):
    while True:
        field = await reader.next()
        if field is None:
            break
        yield field


async def _on_startup(app):
    os.makedirs(config.MEDIA_DIR, exist_ok=True)
    os.makedirs(config.SHARE_DIR, exist_ok=True)
    app["http"] = aiohttp.ClientSession()
    import threading
    threading.Thread(target=app["video"].supervise, daemon=True).start()


async def _on_cleanup(app):
    await app["http"].close()
    app["video"].stop()


def build_app() -> web.Application:
    app = web.Application(middlewares=[auth_mw], client_max_size=8 << 30)
    app["hid"] = HID()
    app["video"] = Video()
    app.add_routes([
        web.get("/", index),
        web.get("/stream", stream),
        web.get("/ws/hid", ws_hid),
        web.get("/api/health", health),
        web.get("/api/video", video_info),
        web.post("/api/video/{action}", video_ctl),
        web.get("/api/media", media_info),
        web.post("/api/media/attach", media_attach),
        web.post("/api/media/eject", media_eject),
        web.post("/api/media/upload", media_upload),
        web.post("/api/media/drop", media_drop),
    ])
    app.router.add_static("/", WEB_DIR, show_index=False)
    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)
    return app
