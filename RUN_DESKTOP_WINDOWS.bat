@echo off
cd /d "%~dp0"
py -3 -m pip install -r requirements-desktop.txt
py -3 desktop.py
