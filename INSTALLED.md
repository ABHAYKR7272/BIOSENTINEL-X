# Development environment setup notes (for BIOSENTINEL X)

## Java JDK 21 (current toolchain — the project is now Java)
- **Distribution:** Eclipse Temurin (OpenJDK) **21.0.11+10**, Windows x64.
- **Why:** the backend was rewritten from C++ to Java; `javac`/`java` are needed to build and run it.
- **Installed via:** portable ZIP from the Adoptium API (no admin, no installer), extracted to a per-user folder.
- **Location:** `%LOCALAPPDATA%\Programs\biosentinel-jdk\jdk-21.0.11+10`
  - `java` / `javac`: `%LOCALAPPDATA%\Programs\biosentinel-jdk\jdk-21.0.11+10\bin`
- **Put it on PATH (optional, recommended):**
  - PowerShell (per-user, permanent):
    `setx PATH "$env:LOCALAPPDATA\Programs\biosentinel-jdk\jdk-21.0.11+10\bin;$env:PATH"`
- **To uninstall:** delete the folder `%LOCALAPPDATA%\Programs\biosentinel-jdk`.

## Not installed (already present on the machine)
- `winget`, `choco` (Chocolatey), `python` (3.14), `curl` — all pre-existing, untouched.
