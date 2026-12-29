@echo off
rem ===========================================================================
rem  blue-team-agent one-click launcher  (ASCII-only on purpose: cmd mis-parses
rem  multi-byte UTF-8 batch files, esp. after chcp; Chinese docs live in
rem  README.md / docs/HOST_DEFENSE.md)
rem
rem    start.bat            -> interactive menu
rem    start.bat 1..9       -> run one action non-interactively
rem    start.bat selftest|guard|monitor|p2p|agent|gui|fw|soceng|model
rem ===========================================================================
chcp 65001 >nul
setlocal EnableExtensions
title blue-team-agent launcher

set "ROOT=%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "RC=0"

rem ---------- interactive flag (needed before python detection) ----------
set "INTERACTIVE=1"
if not "%~1"=="" set "INTERACTIVE=0"

rem ---------- locate python ----------
rem  lookup order: BTAGENT_PYTHON env override -> .venv / venv next to repo ->
rem  ../.venv / ../venv (worktree / VM layout C:\bt\venv) -> VIRTUAL_ENV -> py -> python
set "PYEXE="
set "PYARGS="
if defined BTAGENT_PYTHON if exist "%BTAGENT_PYTHON%" set "PYEXE=%BTAGENT_PYTHON%"
if not defined PYEXE if exist "%ROOT%.venv\Scripts\python.exe" set "PYEXE=%ROOT%.venv\Scripts\python.exe"
if not defined PYEXE if exist "%ROOT%venv\Scripts\python.exe" set "PYEXE=%ROOT%venv\Scripts\python.exe"
if not defined PYEXE if exist "%ROOT%..\.venv\Scripts\python.exe" set "PYEXE=%ROOT%..\.venv\Scripts\python.exe"
if not defined PYEXE if exist "%ROOT%..\venv\Scripts\python.exe" set "PYEXE=%ROOT%..\venv\Scripts\python.exe"
if not defined PYEXE if defined VIRTUAL_ENV if exist "%VIRTUAL_ENV%\Scripts\python.exe" set "PYEXE=%VIRTUAL_ENV%\Scripts\python.exe"
if not defined PYEXE (
    py -3 --version >nul 2>nul
    if not errorlevel 1 (
        set "PYEXE=py"
        set "PYARGS=-3"
    )
)
if not defined PYEXE (
    python --version >nul 2>nul
    if not errorlevel 1 set "PYEXE=python"
)
if not defined PYEXE (
    python3 --version >nul 2>nul
    if not errorlevel 1 set "PYEXE=python3"
)
if not defined PYEXE (
    echo [X] Python not found. Install Python 3.10+ or create .venv:
    echo     python -m venv .venv
    echo     .venv\Scripts\python.exe -m pip install -r requirements.txt
    echo     or set BTAGENT_PYTHON=C:\path\to\python.exe
    if "%INTERACTIVE%"=="1" pause
    exit /b 1
)

cd /d "%ROOT%"

rem ---------- dispatch by argument (non-interactive) ----------
if /i "%~1"=="1" goto :act1
if /i "%~1"=="selftest" goto :act1
if /i "%~1"=="2" goto :act2
if /i "%~1"=="guard" goto :act2
if /i "%~1"=="3" goto :act3
if /i "%~1"=="monitor" goto :act3
if /i "%~1"=="4" goto :act4
if /i "%~1"=="p2p" goto :act4
if /i "%~1"=="5" goto :act5
if /i "%~1"=="agent" goto :act5
if /i "%~1"=="6" goto :act6
if /i "%~1"=="gui" goto :act6
if /i "%~1"=="7" goto :act7
if /i "%~1"=="fw" goto :act7
if /i "%~1"=="8" goto :act8
if /i "%~1"=="soceng" goto :act8
if /i "%~1"=="9" goto :act9
if /i "%~1"=="llm" goto :act9
if /i "%~1"=="serve" goto :act9
if /i "%~1"=="b" goto :actb
if /i "%~1"=="bg" goto :actb
if /i "%~1"=="s" goto :acts
if /i "%~1"=="status" goto :acts
if /i "%~1"=="x" goto :actx
if /i "%~1"=="stop" goto :actx
if /i "%~1"=="a" goto :acta
if /i "%~1"=="autostart" goto :acta
if /i "%~1"=="d" goto :actd
if /i "%~1"=="deploy" goto :actd
if /i "%~1"=="all" goto :actd
if /i "%~1"=="l" goto :actl
if /i "%~1"=="light" goto :actl
if /i "%~1"=="m" goto :actm
if /i "%~1"=="model" goto :actm
if /i "%~1"=="models" goto :actm
if /i "%~1"=="t" goto :actt
if /i "%~1"=="taskhub" goto :actt
if /i "%~1"=="0" goto :eof
if /i "%~1"=="q" goto :eof

:menu
echo.
echo ============================================================
echo   blue-team-agent  ^|  %PYEXE% %PYARGS%
echo ============================================================
echo   [1] doctor + run all module selftests
echo   [2] host defense: live IDS sniff + auto block  (ids --block)
echo   [3] connection monitor: net_sensor loop (optional LLM)
echo   [4] multi-host: P2P node (no central coordinator)
echo   [5] agent triage one alert
echo   [6] read-only GUI console
echo   [7] firewall block status
echo   [8] social-engineering check (attachment / URL / USB)
echo   [9] local model service (llama.cpp via start.ps1)
echo   [M] llama.cpp model registry: list / use <name> / doctor
echo   [T] taskhub: task-acceptance API for oakridge (localhost + whitelist, audited)
echo   [D] ONE-CLICK: deploy deps + discover tools + START ALL modules (background)
echo   [B] background daemon: start (normal profile) ids+monitor+p2p+fw-expire+GUI
echo   [L] background daemon: start LIGHT profile (monitor+GUI only, ~92MB)
echo   [S] background daemon: status (cpu / ram / GUI url)
echo   [X] background daemon: STOP all
echo   [A] autostart at logon: install / status / remove
echo   [0] exit
echo ============================================================
set "CH="
set /p "CH=select [0-9]: "
if "%CH%"=="1" goto :act1
if "%CH%"=="2" goto :act2
if "%CH%"=="3" goto :act3
if "%CH%"=="4" goto :act4
if "%CH%"=="5" goto :act5
if "%CH%"=="6" goto :act6
if "%CH%"=="7" goto :act7
if "%CH%"=="8" goto :act8
if "%CH%"=="9" goto :act9
if /i "%CH%"=="b" goto :actb
if /i "%CH%"=="l" goto :actl
if /i "%CH%"=="s" goto :acts
if /i "%CH%"=="x" goto :actx
if /i "%CH%"=="a" goto :acta
if /i "%CH%"=="m" goto :actm
if /i "%CH%"=="t" goto :actt
if /i "%CH%"=="d" goto :actd
if "%CH%"=="0" goto :eof
echo invalid input: %CH%
goto :menu

rem ===================================================================== 1
:act1
echo.
echo === [1] environment check ===
"%PYEXE%" %PYARGS% -c "import sys; print('Python', sys.version.split()[0], '|', sys.executable)"
"%PYEXE%" %PYARGS% -m ids.cli backends
"%PYEXE%" %PYARGS% -m firewall.cli status
echo.
echo === all module selftests (takes 1-2 min) ===
"%PYEXE%" %PYARGS% tools\run_selftests.py
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== 2
:act2
echo.
echo === [2] IDS live capture + auto block ===
echo NOTE: real blocking needs admin; without it the backend refuses and says why.
set "SECS=300"
if not "%~2"=="" set "SECS=%~2"
if "%INTERACTIVE%"=="1" set /p "SECS=capture seconds [default 300]: "
if "%SECS%"=="" set "SECS=300"
"%PYEXE%" %PYARGS% -m ids.cli sniff --seconds %SECS% --block --out logs\ids_hits.jsonl
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== 3
:act3
echo.
echo === [3] net_sensor connection monitor (loop) ===
set "IV=15"
if not "%~2"=="" set "IV=%~2"
if "%INTERACTIVE%"=="1" set /p "IV=poll interval seconds [default 15]: "
if "%IV%"=="" set "IV=15"
set "USELLM=N"
if "%INTERACTIVE%"=="1" set /p "USELLM=call local LLM for triage? (y/N) [default N]: "
if /i "%USELLM%"=="y" (
    "%PYEXE%" %PYARGS% tools\net_sensor.py --loop --interval %IV% --llm --notify --log-file logs\net_sensor.log
) else (
    "%PYEXE%" %PYARGS% tools\net_sensor.py --loop --interval %IV% --notify --log-file logs\net_sensor.log
)
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== 4
:act4
echo.
echo === [4] P2P multi-host node ===
set "NID=%COMPUTERNAME%"
if "%INTERACTIVE%"=="1" set /p "NID=node id [default %COMPUTERNAME%]: "
if "%NID%"=="" set "NID=%COMPUTERNAME%"
set "PPORT=8200"
if "%INTERACTIVE%"=="1" set /p "PPORT=listen port [default 8200]: "
if "%PPORT%"=="" set "PPORT=8200"
set "PEERS=peers.json"
if "%INTERACTIVE%"=="1" set /p "PEERS=peers file [default peers.json]: "
if "%PEERS%"=="" set "PEERS=peers.json"
if exist "%PEERS%" (
    "%PYEXE%" %PYARGS% -m p2p.cli node --id "%NID%" --port %PPORT% --peers "%PEERS%" --state "logs\p2p_%NID%.json"
) else (
    echo [i] %PEERS% not found - starting with no peers (listen only)
    "%PYEXE%" %PYARGS% -m p2p.cli node --id "%NID%" --port %PPORT% --state "logs\p2p_%NID%.json"
)
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== 5
:act5
echo.
echo === [5] agent triage one alert ===
set "ALERT=actions\examples\alert_fin_ws.txt"
if not "%~2"=="" set "ALERT=%~2"
if "%INTERACTIVE%"=="1" set /p "ALERT=alert file [default %ALERT%]: "
if "%ALERT%"=="" set "ALERT=actions\examples\alert_fin_ws.txt"
if not exist "%ALERT%" (
    echo [X] file not found: %ALERT%
    set "RC=1"
    goto :done
)
"%PYEXE%" %PYARGS% -m agent.agent --alert-file "%ALERT%" --out logs\agent_triage.txt
set "RC=%ERRORLEVEL%"
echo result written to logs\agent_triage.txt
goto :done

rem ===================================================================== 6
:act6
echo.
echo === [6] read-only GUI console ===
echo token is printed below; read-only mode (write APIs return 403). Ctrl+C to stop.
"%PYEXE%" %PYARGS% gui\server.py --read-only --open
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== 7
:act7
echo.
echo === [7] firewall block status ===
"%PYEXE%" %PYARGS% -m firewall.cli status
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== 8
:act8
echo.
echo === [8] social-engineering check (attachment / URL / USB) ===
set "TARGET=%~2"
if "%INTERACTIVE%"=="1" set /p "TARGET=path to file / directory / URL: "
if "%TARGET%"=="" (
    echo [X] nothing to check - pass it as: start.bat 8 ^<path-or-url^>
    set "RC=2"
    goto :done
)
echo %TARGET%| findstr /i /r "^http" >nul
if not errorlevel 1 goto :soc_url
if exist "%TARGET%\*" goto :soc_usb
"%PYEXE%" %PYARGS% -m soceng.cli attach "%TARGET%"
set "RC=%ERRORLEVEL%"
goto :done

:soc_url
"%PYEXE%" %PYARGS% -m soceng.cli url "%TARGET%"
set "RC=%ERRORLEVEL%"
goto :done

:soc_usb
"%PYEXE%" %PYARGS% -m soceng.cli usb "%TARGET%"
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== 9
:act9
echo.
echo === [9] local model service (llama.cpp) ===
echo first run downloads prebuilt llama.cpp and converts GGUF - may take a while.
powershell -NoProfile -ExecutionPolicy Bypass -File start.ps1 -Action up
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== done
:done
echo.
echo --- finished (exit code %RC%) ---
if "%INTERACTIVE%"=="1" (
    pause
    goto :menu
)
exit /b %RC%

rem ===================================================================== M
:actm
echo.
echo === [M] llama.cpp model registry ===
set "SUB=l"
if "%INTERACTIVE%"=="1" set /p "SUB=[l]ist / [u]se <name> / [d]octor? [default l]: "
if /i "%SUB%"=="u" goto :model_use
if /i "%SUB%"=="d" goto :model_doc
"%PYEXE%" %PYARGS% -m agent.models list
"%PYEXE%" %PYARGS% -m agent.models doctor
set "RC=%ERRORLEVEL%"
goto :done

:model_use
set "MNAME="
set /p "MNAME=model name (see [l]ist): "
if "%MNAME%"=="" (
    echo no model name
    set "RC=2"
    goto :done
)
"%PYEXE%" %PYARGS% -m agent.models use %MNAME% --apply
set "RC=%ERRORLEVEL%"
goto :done

:model_doc
"%PYEXE%" %PYARGS% -m agent.models doctor
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== T
:actt
echo.
echo === [T] taskhub: bluebox task-acceptance API (oakridge) ===
echo localhost + whitelist only; non-local requests must use AES-256-GCM envelope; every request audited.
if not exist "keys\oakridge_task.key" "%PYEXE%" %PYARGS% -m taskhub.cli init
"%PYEXE%" %PYARGS% -m taskhub.cli serve
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== D
:actd
echo.
echo === [D] one-click: deploy -^> wire discovered tools -^> start ALL modules (background) ===
echo deps check -^> tool discovery -^> daemon start --profile full -^> open GUI
"%PYEXE%" %PYARGS% tools\deploy.py --discover --wire --start --profile full --open
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== B
:actb
echo.
echo === [B] background daemon start (normal profile) ===
echo no console windows; below-normal priority; logs in logs\run\*.out; GUI url below.
"%PYEXE%" %PYARGS% tools\daemon.py start --profile normal --open
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== L
:actl
echo.
echo === [L] background daemon start (LIGHT profile: monitor + GUI, ~92MB) ===
"%PYEXE%" %PYARGS% tools\daemon.py start --profile light --open
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== S
:acts
echo.
echo === [S] background daemon status ===
"%PYEXE%" %PYARGS% tools\daemon.py status
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== X
:actx
echo.
echo === [X] background daemon stop ===
"%PYEXE%" %PYARGS% tools\daemon.py stop
set "RC=%ERRORLEVEL%"
goto :done

rem ===================================================================== A
:acta
echo.
echo === [A] autostart at logon ===
set "SUB=s"
if "%INTERACTIVE%"=="1" set /p "SUB=install / status / remove? [i/s/r, default s]: "
if /i "%SUB%"=="i" goto :auto_i
if /i "%SUB%"=="install" goto :auto_i
if /i "%SUB%"=="r" goto :auto_r
if /i "%SUB%"=="remove" goto :auto_r
"%PYEXE%" %PYARGS% tools\daemon.py autostart status
set "RC=%ERRORLEVEL%"
goto :done

:auto_i
"%PYEXE%" %PYARGS% tools\daemon.py autostart install
set "RC=%ERRORLEVEL%"
goto :done

:auto_r
"%PYEXE%" %PYARGS% tools\daemon.py autostart remove
set "RC=%ERRORLEVEL%"
goto :done
