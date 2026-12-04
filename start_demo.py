"""Запуск демо: портал (8001) + QalqanEdu (8000). Остановка — Ctrl+C."""
import os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
ps = [subprocess.Popen([sys.executable, "portal.py"], cwd=here),
      subprocess.Popen([sys.executable, "-m", "uvicorn", "qalqan:app", "--port", "8000", "--log-level", "warning"], cwd=here)]
print("Портал под защитой:  http://127.0.0.1:8000\nПортал без защиты:   http://127.0.0.1:8001\nSOC-панель:          http://127.0.0.1:8000/_qalqan/")
try:
    for p in ps: p.wait()
except KeyboardInterrupt:
    for p in ps: p.terminate()
