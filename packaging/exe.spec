# PyInstaller spec for iphone-toolbox (Windows .exe, built by CI).
# vendored core modules ship inside; pymobiledevice3 is collected.
import os

a = Analysis(
    ["../toolbox/gui_server.py"],
    pathex=["../toolbox"],
    datas=[],
    hiddenimports=["pymobiledevice3"],
    excludes=["tkinter"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    name="iphone-toolbox",
    console=True,
    upx=False,
)
