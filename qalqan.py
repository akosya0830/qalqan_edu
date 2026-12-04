"""QalqanEdu — реверс-прокси (FastAPI) перед учебным порталом. Запуск: uvicorn qalqan:app --port 8000"""
import asyncio, os, time
from contextlib import asynccontextmanager
from http.cookiejar import DefaultCookiePolicy
import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse
from core import Guard, fp_of

UPSTREAM = os.getenv("UPSTREAM", "http://127.0.0.1:8001")
MONITORED = ["/"]                      # страницы под контролем целостности
INTERVAL = float(os.getenv("CHECK_INTERVAL", "1"))
TG_TOKEN, TG_CHAT = os.getenv("TG_TOKEN"), os.getenv("TG_CHAT_ID")
RESTORE_KEY = os.getenv("RESTORE_KEY", "demo-restore-key")
TITLES = {"deface": "Дефейс: подмена страницы", "hijack": "Перехват сессии", "scraping": "Массовый парсинг данных"}
HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}
DASH = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html"), encoding="utf-8").read()

g, http = Guard(), None

async def notify(text):
    print("[Telegram]", text.replace("\n", " | "), flush=True)
    if TG_TOKEN and TG_CHAT:
        try:
            await http.post(f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
                            json={"chat_id": TG_CHAT, "text": text}, timeout=5)
        except Exception as e:
            print("Telegram: ошибка отправки:", e)

async def alert(kind, msg, ip="-", sev="crit"):
    g.event(kind, msg, ip, sev)
    await notify(f"🛡 QalqanEdu | {TITLES[kind]}\nВремя: {time.strftime('%H:%M:%S')}\nIP: {ip}\n{msg}")

async def fetch(path):
    return (await http.get(UPSTREAM + path, headers={"accept-encoding": "identity"})).content

async def check_integrity():
    for p in MONITORED:
        try: body = await fetch(p)
        except Exception: continue                      # источник недоступен
        if p not in g.base: g.snapshot(p, body); continue
        diff = g.verify(p, body)
        if diff and not g.attack:
            g.attack = True
            await alert("deface", f"Страница {p} изменена. Пользователям отдаётся эталонная копия.\n{diff}")
        elif not diff and g.attack:
            g.attack = False
            g.event("info", "Страница совпала с эталоном — штатный режим", sev="ok")

async def monitor():
    while True:
        await check_integrity()
        await asyncio.sleep(INTERVAL)

@asynccontextmanager
async def lifespan(app):
    global http
    http = httpx.AsyncClient(timeout=10)
    http.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))   # прокси не хранит чужие cookie
    task = asyncio.create_task(monitor())
    yield
    task.cancel(); await http.aclose()

app = FastAPI(lifespan=lifespan)

def deny(code, text, clear=False):
    g.blocked += 1
    h = {"X-Qalqan": "blocked"}
    if clear: h["Set-Cookie"] = "sid=; Path=/; Max-Age=0"
    return HTMLResponse("<meta charset=utf-8><body style='font:16px system-ui;background:#0d1b24;color:#e4edf1;padding:3rem'>"
                        f"<h2>QalqanEdu: доступ ограничен</h2><p>{text}</p>", status_code=code, headers=h)

# ---------- SOC-панель ----------
@app.get("/_qalqan/")
async def dash(): return HTMLResponse(DASH)

@app.get("/_qalqan/api/state")
async def state():
    return {"status": "attack" if g.attack else "ok", "target": UPSTREAM, "requests": g.requests,
            "blocked": g.blocked, "counters": g.counters, "log": list(g.log)[:40],
            "telegram": bool(TG_TOKEN and TG_CHAT)}

@app.post("/_qalqan/api/approve")
async def approve():
    for p in MONITORED: g.snapshot(p, await fetch(p))
    g.attack = False
    g.event("info", "Администратор подтвердил изменения — принят новый эталон", sev="ok")
    return {"ok": True}

@app.post("/_qalqan/api/restore")
async def restore():
    r = await http.post(UPSTREAM + "/internal/restore", headers={"x-restore-key": RESTORE_KEY})
    g.event("info", f"Источник восстановлен из резервной копии (HTTP {r.status_code})", sev="ok")
    await check_integrity()
    return {"ok": r.status_code == 200}

# ---------- прокси ----------
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def proxy(request: Request, path: str):
    full = "/" + path
    ip = request.client.host if request.client else "?"
    ua = request.headers.get("user-agent", "")
    sid = request.cookies.get("sid") if full != "/login" else None
    fpkey = f"{ip}|{fp_of(ua)}"
    g.requests += 1

    if full.startswith("/internal"): return deny(404, "Не найдено.")
    if g.is_banned(fpkey): return deny(429, "Слишком много запросов. Доступ временно закрыт.")
    if sid:
        why = g.check_session(sid, ip, ua)
        if why == "hijack":
            await alert("hijack", f"Сессия {sid[:6]}… открыта с другого устройства (отпечаток браузера не совпал). Сессия сброшена.", ip)
        if why: return deny(401, "Сессия сброшена. Войдите заново.", clear=True)
    if g.rate_limited(sid or fpkey, fpkey, sid):
        await alert("scraping", f"{LIMIT_TXT} Доступ закрыт на 60 с, сессия сброшена.", ip, "warn")
        return deny(429, "Подозрительно частые запросы к данным студентов.")

    if g.attack and request.method != "GET" and full.startswith("/api/admin"):
        return deny(423, "Изменения заблокированы до решения службы ИБ.")
    if g.attack and request.method == "GET" and full in g.base:
        return HTMLResponse(g.base[full][1], headers={"X-Qalqan": "fallback"})

    url = UPSTREAM + full + ("?" + request.url.query if request.url.query else "")
    h = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
    h["accept-encoding"], h["x-forwarded-for"] = "identity", ip
    r = await http.request(request.method, url, headers=h, content=await request.body(), follow_redirects=False)

    out = Response(r.content, status_code=r.status_code)
    for k, v in r.headers.multi_items():
        if k.lower() not in HOP | {"content-encoding"}: out.headers.append(k, v)
        if k.lower() == "set-cookie" and full == "/login" and v.startswith("sid="):
            g.bind_session(v[4:].split(";")[0], ip, ua)       # привязка сессии к браузеру
    if request.method != "GET" and full.startswith("/api/admin") and r.status_code < 400:
        await check_integrity()                              # проверка сразу после записи
    return out

LIMIT_TXT = "Более 30 запросов за 10 секунд к данным студентов."
