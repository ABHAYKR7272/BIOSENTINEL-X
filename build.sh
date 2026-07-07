#!/usr/bin/env bash
# ===================================================================
#  BIOSENTINEL X - build (pure JDK, zero dependencies)
#  Produces a self-contained, runnable biosentinel-x.jar.
#  Requires a JDK 17+ on PATH (Temurin 21 recommended).
# ===================================================================
set -e
cd "$(dirname "$0")"
command -v javac >/dev/null 2>&1 || { echo "[!] javac not found — install a JDK 17+ (e.g. Temurin 21)"; exit 1; }

echo "Building biosentinel-x.jar ..."
rm -rf build && mkdir -p build
find src/main/java -name '*.java' > sources.txt
javac -d build @sources.txt
rm -f sources.txt
jar --create --file biosentinel-x.jar --main-class com.biosentinel.Main -C build .

echo
echo "[OK] Built biosentinel-x.jar"
echo "     Run:  java -jar biosentinel-x.jar --web ."
echo "     Open: http://localhost:8765"
