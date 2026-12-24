@echo off
setlocal
py -m venv .venv
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
if not exist .env (
  copy .env.example .env
  echo A local .env file has been created. Review and change its secrets now.
  notepad .env
)
echo.
echo The ML model is a separate training step. See README.md for details.
echo Starting Cyber Shield AI on http://127.0.0.1:5000
python app.py
pause
