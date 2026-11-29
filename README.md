# MR.DOTEXE Security Suite — PySide6 Desktop Edition

A dark red/black PySide6 desktop application bringing five defensive, local-first utilities into one interface.

**GitHub:** https://github.com/MrDotExe  
**Brand asset:** https://i.postimg.cc/bwtc5xcX/Mr-EXE-transparent.webp  
**Copyright:** © 2026 MR.DOTEXE. All rights reserved. See `COPYRIGHT.txt`.

## Included tools

- **Log Analyzer:** parses common SSH authentication log formats and flags repeated failures.
- **File Integrity:** creates and verifies SHA-256 manifests for a selected folder.
- **Network Monitor:** read-only local interface and connection snapshot; `psutil` adds connection details.
- **Phishing Detector:** offline URL heuristics; it does not visit submitted URLs.
- **Password Audit:** local password-strength estimate; input is not saved or transmitted.

## Run from source (Windows)

1. Install Python 3.11 or newer (64-bit).
2. Extract this folder.
3. Double-click `RUN-SOURCE.bat`.

Or from a terminal:

```powershell
python -m pip install -r requirements.txt
python app.py
```

## Build a Windows EXE

Double-click `BUILD-EXE.bat`. It installs dependencies and runs PyInstaller.
The resulting executable is under:

`dist\MR-DOTEXE-Security-Suite\MR-DOTEXE-Security-Suite.exe`

This uses an **onedir** build. Distribute the complete `MR-DOTEXE-Security-Suite` folder, not only the EXE. Build on Windows for a Windows executable. PyInstaller does not cross-compile Windows binaries from Linux/macOS.

## Notes

- The GUI is a single desktop application with a sidebar and separate tool pages.
- Network monitoring is read-only; some process/connection details may require elevated permissions.
- URL risk scores are heuristic indicators, not a verdict that a site is safe or malicious.
- Password scoring is an educational estimate, not a formal password-cracking benchmark.
- No evasion, persistence, credential theft, or remote-control functionality is included.

## Copyright / license

All rights reserved. No open-source license is granted. Do not add an OSI/open-source license unless the copyright holder explicitly chooses to do so. Public visibility on GitHub does not itself grant reuse rights.
