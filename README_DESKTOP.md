# SafeLink Desktop Edition

SafeLink now has a Windows desktop launcher that embeds the existing web dashboard in a native application window. The Flask API, 12-check heuristic scanner, SQLite persistence, validation, security headers, and existing frontend remain in use.

## Run from source (Windows)
1. Install Python 3.10 or newer.
2. Double-click `RUN_DESKTOP_WINDOWS.bat` (or run `python -m pip install -r requirements-desktop.txt` followed by `python desktop.py`).

## Build a Windows application
1. On a Windows PC, double-click `build_windows.bat`.
2. Wait for PyInstaller to finish.
3. The application will be in `dist\\SafeLink\\SafeLink.exe`. Distribute the complete `dist\\SafeLink` folder.

The first build requires an internet connection to install Python packages. The built app uses the Microsoft Edge WebView2 runtime supplied by Windows; install the Evergreen WebView2 Runtime if it is missing.

## Data location
Scan history is stored locally at `%LOCALAPPDATA%\\SafeLink\\safelink.db` for packaged builds. Running from source stores data in `user_data\\safelink.db`.

## Important detection limitation
SafeLink performs local lexical/structural heuristic analysis only. It does not open submitted URLs or query verified phishing blocklists/threat-intelligence feeds. A `safe` verdict is not a guarantee that a website is legitimate.

## Existing web/API mode
The original `python app.py` workflow and REST endpoints remain available unchanged.
