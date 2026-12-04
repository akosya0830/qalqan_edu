"""Ядро защиты QalqanEdu: целостность страниц, привязка сессий, лимиты запросов. Без зависимостей."""
import collections, difflib, hashlib, os, time

WINDOW, LIMIT, BAN_SEC = 10, 30, 60          # >30 запросов за 10 с -> блокировка на 60 с
STRICT_IP = os.getenv("STRICT_IP") == "1"    # 1 = смена IP тоже сбрасывает сессию

def sha(b): return hashlib.sha256(b).hexdigest()
def fp_of(ua): return sha((ua or "").encode())[:12]   # отпечаток браузера

class Guard:
    def __init__(self):
        self.base, self.bind, self.banned = {}, {}, {}
        self.revoked = set()
        self.hits = collections.defaultdict(collections.deque)
        self.log = collections.deque(maxlen=200)
        self.counters = {"deface": 0, "scraping": 0, "hijack": 0}
        self.requests = self.blocked = 0
        self.attack = False
        self.started = time.time()

    def event(self, kind, msg, ip="-", sev="info"):
        if kind in self.counters: self.counters[kind] += 1
        self.log.appendleft({"t": time.strftime("%H:%M:%S"), "kind": kind, "sev": sev, "ip": ip, "msg": msg})

    # --- контроль целостности ---
    def snapshot(self, path, body):
        self.base[path] = (sha(body), body.decode("utf-8", "replace"))

    def verify(self, path, body):
        """None, если страница совпала с эталоном; иначе короткий diff."""
        h, text = self.base[path]
        if sha(body) == h: return None
        d = difflib.unified_diff(text.splitlines(), body.decode("utf-8", "replace").splitlines(),
                                 "эталон", "сейчас", n=0, lineterm="")
        ch = [l[:160] for l in d if l[:1] in "+-" and l[:3] not in ("+++", "---")]
        return "\n".join(ch[:8]) or "содержимое изменено"

    # --- сессии ---
    def bind_session(self, sid, ip, ua): self.bind[sid] = (fp_of(ua), ip)

    def check_session(self, sid, ip, ua):
        """None — всё хорошо; 'revoked' — сессия уже сброшена; 'hijack' — похоже на кражу."""
        if sid in self.revoked: return "revoked"
        b = self.bind.get(sid)
        if not b: return None
        if b[0] != fp_of(ua) or (STRICT_IP and b[1] != ip):
            self.revoked.add(sid)
            self.banned[f"{ip}|{fp_of(ua)}"] = time.time() + BAN_SEC
            return "hijack"
        if b[1] != ip:   # мобильный пользователь: только предупреждение
            self.bind[sid] = (b[0], ip)
            self.event("info", f"Сессия {sid[:6]}…: IP {b[1]} → {ip}, браузер тот же", ip, "warn")
        return None

    # --- анти-парсинг ---
    def is_banned(self, fpkey): return self.banned.get(fpkey, 0) > time.time()

    def rate_limited(self, key, ban_key, sid=None):
        now = time.time(); q = self.hits[key]; q.append(now)
        while q and q[0] < now - WINDOW: q.popleft()
        if len(q) <= LIMIT: return False
        self.banned[ban_key] = now + BAN_SEC; q.clear()
        if sid: self.revoked.add(sid)
        return True
