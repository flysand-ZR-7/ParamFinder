#!/usr/bin/env bash
# ==============================================================================
# Linux / Cross-Platform Build Script for ParamFinder v2.0
# Zero external dependencies — builds standalone executable ParamFinder.jar
# ==============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build_classes"

echo "[*] Compiling ParamFinder v2.0 (Java 8+ bytecode for Linux/macOS/Windows)..."
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

javac -source 1.8 -target 1.8 -d "$BUILD_DIR" "$SCRIPT_DIR"/src/main/java/org/Mouath/Main.java

jar cfe "$SCRIPT_DIR/ParamFinder.jar" org.Mouath.Main -C "$BUILD_DIR" .
rm -rf "$BUILD_DIR"

echo "[+] Built standalone executable JAR: $SCRIPT_DIR/ParamFinder.jar"
echo "[+] Try: java -jar ParamFinder.jar -d example.com -all -o output.txt"
