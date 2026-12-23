@echo off
rem Copies the extension to Program Files, where only an administrator can change or delete it.
rem Right-click this file and choose "Run as administrator".
chcp 65001 >nul
net session >nul 2>&1
if errorlevel 1 (
  echo Нужны права администратора: нажмите на файл правой кнопкой и выберите "Запуск от имени администратора".
  pause
  exit /b 1
)
if not exist "%~dp0kulpu\manifest.json" (
  echo Рядом нет папки kulpu. Распакуйте архив целиком и запустите файл из него.
  pause
  exit /b 1
)
robocopy "%~dp0kulpu" "%ProgramFiles%\Kulpu" /E /NFL /NDL /NJH /NJS >nul
if errorlevel 8 (
  echo Не удалось скопировать файлы.
  pause
  exit /b 1
)
echo Готово: расширение лежит в "%ProgramFiles%\Kulpu".
echo Теперь в chrome://extensions нажмите "Загрузить распакованное расширение" и выберите эту папку.
pause
