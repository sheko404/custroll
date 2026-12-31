#!/usr/bin/env bash
# Build Custroll for Windows single-file EXE (.NET 10)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIN_DIR="$SCRIPT_DIR/windows-app"
OUT_DIR="$SCRIPT_DIR/dist"

echo "Publishing Custroll for Windows (win-x64)..."
dotnet publish "$WIN_DIR/Custroll.Windows.csproj" \
    -c Release \
    -r win-x64 \
    --no-self-contained \
    -o "$WIN_DIR/publish"

mkdir -p "$OUT_DIR"
cp "$WIN_DIR/publish/Custroll.exe" "$OUT_DIR/Custroll.exe"
ls -lh "$OUT_DIR/Custroll.exe"
echo "Built: $OUT_DIR/Custroll.exe"
