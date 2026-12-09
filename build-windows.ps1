param(
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

if ($Clean) {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue build, dist, NEXUS.spec
}

Write-Host "Building dist\NEXUS.exe with PyInstaller (--onefile --windowed)..."
python -m PyInstaller `
    --noconfirm `
    --onefile `
    --windowed `
    --name NEXUS `
    --icon src\nexus\assets\nexus_logo.ico `
    --add-data "src\nexus\assets;nexus\assets" `
    --add-data "src\nexus\broker\dashboard.html;nexus\broker" `
    --paths src `
    --hidden-import uvicorn.logging `
    --hidden-import uvicorn.loops.auto `
    --hidden-import uvicorn.protocols.http.auto `
    --hidden-import uvicorn.lifespan.on `
    --hidden-import psycopg `
    --hidden-import psycopg_binary `
    --hidden-import pymysql `
    --hidden-import sqlalchemy.dialects.postgresql `
    --hidden-import sqlalchemy.dialects.mysql `
    src\nexus\main.py

if (-not (Test-Path "dist\NEXUS.exe")) {
    throw "Build failed: dist\NEXUS.exe not found."
}

Write-Host "Build succeeded: $(Resolve-Path dist\NEXUS.exe)"
