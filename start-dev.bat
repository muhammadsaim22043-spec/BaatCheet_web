@echo off
SET "PATH=C:\Program Files\nodejs;%PATH%"
echo Starting CloudChat Dev Server on http://localhost:5173 ...
call npm.cmd run dev
