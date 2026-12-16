@echo off
rem Starts MTGUARD. Settings (MEGU models, key file) are in .env
cd /d "%~dp0backend"
python manage.py run --port 8000
