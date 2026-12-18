# Build the Windows executables with PyInstaller.
#
#   .\venv\Scripts\Activate.ps1
#   .\build_exe.ps1
#
# Output (in dist\):
#   usbfw.exe      command line:  usbfw.exe run | scan | allow | lockdown on ...
#   usbfw-gui.exe  double-click for the window; also runs the monitor silently
#                  for autostart and the GUI's "Start monitor" button
# Keep both .exe files in the same folder. storage\, logs\ and reports\ are
# created next to them on first run.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m pip install --upgrade pyinstaller

# Fresh build every time
Remove-Item -Recurse -Force build, dist -ErrorAction SilentlyContinue
Remove-Item -Force usbfw.spec, usbfw-gui.spec -ErrorAction SilentlyContinue

$common = @(
    "--noconfirm", "--onefile", "--clean",
    "--collect-submodules", "watchdog",      # file auditing backend
    "--hidden-import", "platforms.windows.adapter",
    "--hidden-import", "gui"
)

python -m PyInstaller @common --console  --name usbfw     main.py
python -m PyInstaller @common --windowed --name usbfw-gui launcher_gui.py

Write-Host ""
Write-Host "Built:" -ForegroundColor Green
Get-ChildItem dist\*.exe | ForEach-Object { "  {0}  ({1:N1} MB)" -f $_.Name, ($_.Length / 1MB) }