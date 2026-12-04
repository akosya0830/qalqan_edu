"""Макет учебного портала (LMS) для демо. Только стандартная библиотека. Порт: PORT (по умолчанию 8001).
Все данные студентов синтетические."""
import copy, html, json, os, random, secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

RESTORE_KEY = os.getenv("RESTORE_KEY", "demo-restore-key")
USERS = {"admin": ("admin123", "admin"), "teacher": ("teacher123", "teacher")}
SCHEDULE = [("Пн 09:00", 1, "ауд. 301"), ("Вт 11:00", 2, "ауд. 214"), ("Ср 09:00", 3, "ауд. 118"), ("Чт 13:00", 4, "ауд. 305")]
FIRST = ["Айдар", "Динара", "Арман", "Мадина", "Ернар", "Алия", "Тимур", "Аружан", "Нурсултан", "Томирис"]
LAST = ["Сатыбалдиев", "Касымова", "Омаров", "Жумабаева", "Серикбаев", "Нургалиева", "Ахметов", "Бекова"]
rnd = random.Random(7)
DATA = {"subjects": {1: "Алгоритмы и структуры данных", 2: "Операционные системы", 3: "Базы данных", 4: "Проектирование ПО"},
        "students": [{"id": i, "name": f"{FIRST[i % 10]} {LAST[(i * 3) % 8]}", "iin": "00" + str(rnd.randint(10**9, 10**10 - 1)),
                      "grades": {k: rnd.randint(62, 98) for k in range(1, 5)}} for i in range(1, 41)]}
BACKUP, SESSIONS = copy.deepcopy(DATA), {}

CSS = ("<style>body{margin:0;font:15px system-ui,sans-serif;background:#f3f6f9;color:#1b2733}header{background:#1d4e89;color:#fff;padding:14px 28px;font-size:18px}"
       "main{max-width:900px;margin:24px auto;padding:0 20px}table{border-collapse:collapse;width:100%;background:#fff;margin:12px 0 28px}"
       "td,th{border:1px solid #d5dde5;padding:6px 10px;text-align:left}th{background:#e6edf4}a{color:#1d4e89}input,select,button{font:inherit;padding:6px;margin:3px}</style>")

def page(title, body):
    return f"<!doctype html>\n<meta charset=utf-8>\n<title>{title}</title>\n{CSS}\n<header>Учебный портал AITU (демо) — {title}</header>\n<main>\n{body}\n</main>\n".encode()

def index():
    sub = DATA["subjects"]
    head = "".join(f"<th>{html.escape(n)}</th>" for n in sub.values())
    rows = "\n".join(f"<tr><td>{html.escape(s['name'])}</td>" + "".join(f"<td>{s['grades'][k]}</td>" for k in sub) + "</tr>"
                     for s in DATA["students"][:8])
    sch = "\n".join(f"<tr><td>{d}</td><td>{html.escape(sub[k])}</td><td>{a}</td></tr>" for d, k, a in SCHEDULE)
    return page("Главная", f"<h2>Расписание</h2>\n<table>\n<tr><th>Время</th><th>Предмет</th><th>Аудитория</th></tr>\n{sch}\n</table>\n"
                f"<h2>Журнал успеваемости</h2>\n<table>\n<tr><th>Студент</th>{head}</tr>\n{rows}\n</table>\n<a href=\"/login\">Вход для преподавателей</a>")

def admin():
    opts = "".join(f"<option value={k}>{html.escape(v)}</option>" for k, v in DATA["subjects"].items())
    return page("Админ-панель", f"""<h2>Предметы</h2><select id=s>{opts}</select><input id=n placeholder="Новое название">
<button onclick="send('/api/admin/subject',{{id:+s.value,name:n.value}})">Переименовать</button>
<h2>Оценки</h2><input id=v type=number value=100 min=0 max=100>
<button onclick="send('/api/admin/grade',{{value:+v.value}})">Выставить всем</button>
<script>async function send(u,d){{const r=await fetch(u,{{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify(d)}});alert(r.status+' '+(await r.text()).slice(0,200));location.reload()}}</script>""")

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def role(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return SESSIONS.get(c["sid"].value) if "sid" in c else None
    def js(self, obj, code=200): self.send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/": return self.send(200, index())
        if p == "/login": return self.send(200, page("Вход", "<form method=post><input name=user placeholder=Логин><input name=password type=password placeholder=Пароль><button>Войти</button></form>"))
        if p == "/admin": return self.send(200, admin()) if self.role() == "admin" else self.send(403, page("Доступ", "Нужны права администратора"))
        if p.startswith("/api/students"):
            if not self.role(): return self.js({"error": "нужна авторизация"}, 401)
            tail = p[len("/api/students"):].strip("/")
            if not tail: return self.js([{"id": s["id"], "name": s["name"]} for s in DATA["students"]])
            s = next((s for s in DATA["students"] if str(s["id"]) == tail), None)
            return self.js(s) if s else self.js({"error": "нет такого"}, 404)
        self.send(404, page("404", "Не найдено"))

    def do_POST(self):
        p = self.path.split("?")[0]
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if p == "/login":
            f = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
            u = USERS.get(f.get("user"))
            if not u or u[0] != f.get("password"): return self.send(401, page("Вход", "Неверный логин или пароль"))
            sid = secrets.token_hex(16); SESSIONS[sid] = u[1]
            return self.send(303, b"", extra=[("Set-Cookie", f"sid={sid}; Path=/; HttpOnly"), ("Location", "/admin" if u[1] == "admin" else "/")])
        if p == "/internal/restore":
            if self.headers.get("x-restore-key") != RESTORE_KEY: return self.js({"error": "ключ"}, 403)
            DATA.clear(); DATA.update(copy.deepcopy(BACKUP)); return self.js({"ok": True})
        if p.startswith("/api/admin/"):
            if self.role() != "admin": return self.js({"error": "только администратор"}, 403)
            try: d = json.loads(raw or b"{}")
            except ValueError: return self.js({"error": "json"}, 400)
            if p.endswith("/subject"):
                DATA["subjects"][int(d["id"])] = str(d["name"])[:80]
            elif p.endswith("/grade"):
                v = max(0, min(100, int(d["value"])))
                for s in DATA["students"]:
                    if d.get("student_id") in (None, s["id"]):
                        for k in s["grades"]:
                            if d.get("subject_id") in (None, k): s["grades"][k] = v
            else: return self.js({"error": "?"}, 404)
            return self.js({"ok": True})
        self.send(404, page("404", "Не найдено"))

if __name__ == "__main__":
    port = int(os.getenv("PORT", "8001"))
    print(f"Портал: http://127.0.0.1:{port}  (admin/admin123, teacher/teacher123)")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
