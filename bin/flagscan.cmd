@REM flagscan from any folder (Step 35): with this folder on your PATH, type: flagscan hkcert26 chall.png
@REM The next two lines keep cmd.exe from running a python.bat or python.exe out of the folder you are in (Step 53)
@setlocal
@set NoDefaultCurrentDirectoryInExePath=1
@python "%~dp0..\flagscan.py" %*
