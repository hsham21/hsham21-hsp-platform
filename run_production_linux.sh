#!/usr/bin/env bash
set -e
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
exec gunicorn --workers 2 --threads 4 --timeout 60 --bind 0.0.0.0:8000 wsgi:application
