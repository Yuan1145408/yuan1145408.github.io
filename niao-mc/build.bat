@echo off
chcp 65001 >nul
setlocal

where g++ >nul 2>nul
if errorlevel 1 (
    echo g++ not found. Install MinGW-w64 or MSYS2 and add its bin to PATH.
    pause
    exit /b 1
)

echo Compiling...
g++ -std=c++17 -O2 -Wall -Wextra -o niao_demo.exe cpp\niao_core.cpp cpp\niao_demo.cpp

if errorlevel 1 (
    echo Build failed.
    pause
    exit /b 1
)

echo Build OK: niao_demo.exe
echo.
niao_demo.exe
echo.
pause
