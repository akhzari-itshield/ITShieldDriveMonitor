# ITShield Drive Monitor

Windows file-monitoring application with Python/PySide6 and C++/Qt 6 versions.

## Run the Python version

Requires Python 3.10 or newer.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python drive_monitor.py
```

## Build the C++ version

Requires CMake 3.21 or newer, Qt 6.5 or newer (Core, Gui, Widgets), and a
compatible C++17 compiler. For the existing Windows build, use MSVC 2022.

```powershell
cmake -S . -B build -DCMAKE_PREFIX_PATH="C:\Qt\6.x.x\msvc2022_64"
cmake --build build --config Release
```

Replace the example Qt path with the Qt installation path on your machine.

## Fonts

Vazirmatn font files are in `assets/fonts/`. Their license is included as
`assets/fonts/OFL.txt`.
