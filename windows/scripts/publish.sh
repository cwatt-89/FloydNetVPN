#!/bin/bash
# Builds the Windows downloads: dist/FloydNetVPN-x64.exe and dist/FloydNetVPN-arm64.exe.
# Each is one self-contained file with the matching signed wireguard.dll embedded (the kernel
# driver must be native, so ARM64 Windows needs the arm64 build). Works from macOS.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf publish
for rid in win-x64 win-arm64; do
  dotnet publish -c Release -r "$rid" --self-contained \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o "publish/$rid" >/dev/null
  mkdir -p ../dist
  cp "publish/$rid/FloydNetVPN.exe" "../dist/FloydNetVPN-${rid#win-}.exe"
  echo "Built $(cd ..; pwd)/dist/FloydNetVPN-${rid#win-}.exe"
done
