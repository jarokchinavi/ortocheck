; Inno Setup script: Orto-Setup.exe for Windows (free tool, unsigned on purpose for now).
; Build: iscc /DAppVersion=0.3.16 desktop\orto-windows.iss   (needs dist\Orto from PyInstaller)
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
[Setup]
AppName=Orto
AppVersion={#AppVersion}
AppPublisher=Orto
DefaultDirName={localappdata}\Programs\Orto
DefaultGroupName=Orto
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=Orto-Setup
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
InfoBeforeFile=installer-notice.txt
UninstallDisplayName=Orto
SetupIconFile=icons\orto.ico
UninstallDisplayIcon={app}\Orto.exe
[Files]
Source: "..\dist\Orto\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
[Icons]
Name: "{group}\Orto"; Filename: "{app}\Orto.exe"
Name: "{userdesktop}\Orto"; Filename: "{app}\Orto.exe"; Tasks: desktopicon
Name: "{userstartup}\Orto"; Filename: "{app}\Orto.exe"; Tasks: autostart
[Tasks]
Name: "desktopicon"; Description: "Put an Orto icon on the desktop"
Name: "autostart"; Description: "Start Orto when this computer starts"
[Run]
; Windows keeps old shortcut pictures in a cache: refresh it so the new Orto icon shows at once
Filename: "{sys}\ie4uinit.exe"; Parameters: "-show"; Flags: runhidden nowait skipifdoesntexist
Filename: "{app}\Orto.exe"; Description: "Start Orto now"; Flags: postinstall nowait skipifsilent
; Your Orto data lives in %APPDATA%\Orto and is NOT removed when you uninstall.
