@echo off
rem HYDRA Live demo launcher for Windows: the local backend plus the deterministic demo chatbot
rem at http://127.0.0.1:3000/demo (synthetic, no AI model).
rem
rem   scripts\windows\hydra-demo.cmd --extension-id abcdefghijklmnopabcdefghijklmnop
rem   scripts\windows\hydra-demo.cmd          (demo chatbot only, when the side panel starts the backend itself)
rem
rem It runs hydra-live.cmd with --demo, so Python is chosen the same way.
call "%~dp0hydra-live.cmd" --demo %*
exit /b %ERRORLEVEL%
