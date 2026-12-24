@echo off
setlocal
set "ROOT=%~dp0"
set "PUBLISH=%ROOT%release\win-x64"
dotnet publish "%ROOT%src\DomainScope.Cli\DomainScope.Cli.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o "%PUBLISH%"
if errorlevel 1 exit /b %errorlevel%
if not exist "%ROOT%release" mkdir "%ROOT%release"
copy /Y "%PUBLISH%\DomainScope.Cli.exe" "%ROOT%release\DomainScope.exe" >nul
if errorlevel 1 exit /b %errorlevel%
powershell -NoProfile -Command "$hash = (Get-FileHash -LiteralPath '%ROOT%release\DomainScope.exe' -Algorithm SHA256).Hash.ToLowerInvariant(); Set-Content -LiteralPath '%ROOT%release\DomainScope.exe.sha256' -Value ($hash + '  DomainScope.exe') -Encoding ascii"
if errorlevel 1 exit /b %errorlevel%
echo Built %ROOT%release\DomainScope.exe
