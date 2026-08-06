@echo off
python -m venv .venv
call .venv\Scripts\activate
python -m pip install -r requirements.txt
waitress-serve --listen=0.0.0.0:8000 wsgi:application
pause
