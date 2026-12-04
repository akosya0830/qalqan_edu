"""Атака №2: кража сессии + массовая выгрузка студентов.
python attack_scraper.py [http://127.0.0.1:8001 для запуска без защиты]"""
import sys, requests
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
def login(ua):
    r = requests.post(BASE + "/login", data={"user": "teacher", "password": "teacher123"}, headers={"User-Agent": ua}, allow_redirects=False)
    return r.headers["Set-Cookie"].split(";")[0][4:]
sid = login("Mozilla/5.0 (Macintosh) TeacherMac")
r = requests.get(BASE + "/api/students/1", headers={"User-Agent": "python-requests/stolen", "Cookie": "sid=" + sid})
print(f"[1] Украденная сессия преподавателя с чужого устройства: HTTP {r.status_code}" + ("  <- перехват заблокирован" if r.status_code == 401 else "  <- ДОСТУП ПОЛУЧЕН"))
H = {"User-Agent": "ScraperBot/1.0", "Cookie": "sid=" + login("ScraperBot/1.0")}
got = 0
for i in range(1, 41):
    r = requests.get(f"{BASE}/api/students/{i}", headers=H)
    if r.status_code != 200:
        print(f"[2] Парсинг остановлен на запросе {i}: HTTP {r.status_code}  <- блокировка QalqanEdu"); break
    got += 1
print(f"    Выгружено записей с ИИН: {got} из 40")
