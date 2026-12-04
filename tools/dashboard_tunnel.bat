@echo off
REM HoneyGuard SOC dashboard - SSH tunnel (keep this window open while using the dashboard)
set KEY=%USERPROFILE%\.ssh\aws-key.pem
set HOST=ubuntu@AWS_PUBLIC_IP

if not exist "%KEY%" (
  echo [ERROR] Key not found: %KEY%
  echo Copy aws-key.pem to %USERPROFILE%\.ssh\ first.
  pause
  exit /b 1
)

echo Connecting SSH tunnel to %HOST% ...
echo Dashboard: http://localhost:8501   (close this window to disconnect)
start "" cmd /c "timeout /t 4 >nul & start http://localhost:8501"
ssh -i "%KEY%" -N -L 8501:127.0.0.1:8501 -o ServerAliveInterval=60 -o ExitOnForwardFailure=yes %HOST%
echo.
echo [Disconnected] If you saw an error above, check the guide.
pause
