; RAN Guard installer, built with Inno Setup 7 or 6 (free): packaging\build_installer.bat
; Per-user install: no administrator rights, nothing changes for other users of the computer.
; Build RAN Guard.exe first (packaging\build_exe.bat): this script packs build\dist\RAN Guard.

#define AppName "RAN Guard"
#define AppVersion "1.0.0"
#define AppExe "RAN Guard.exe"

[Setup]
AppId={{8C1F0E3A-5B7D-4E2A-9C41-2F6D7B3A9E10}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Husain Abdulla
AppComments=Scans files before they open: real type, macros and Windows Defender
DefaultDirName={localappdata}\Programs\{#AppName}
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\build\installer
OutputBaseFilename=RAN-Guard-Setup-{#AppVersion}
SetupIconFile=..\backend\guard\ran_guard.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "..\build\dist\RAN Guard\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"

[Run]
; Adds "Scan with RAN Guard" to the right-click menu and registers the Office, PDF and ZIP types
Filename: "{app}\{#AppExe}"; Parameters: "--install"; StatusMsg: "Adding RAN Guard to Windows..."; Flags: waituntilterminated
; Windows lets only the user choose default programs: offer the settings page at the end
Filename: "ms-settings:defaultapps"; Description: "Open Default apps to turn RAN Guard on for Office, PDF and ZIP files"; Flags: postinstall shellexec skipifsilent nowait

[UninstallRun]
; Removes the right-click entry, the file types and the Default apps entry
Filename: "{app}\{#AppExe}"; Parameters: "--uninstall"; RunOnceId: "RANGuardUninstall"; Flags: waituntilterminated

[UninstallDelete]
; The log folder (%LOCALAPPDATA%\RANGuard)
Type: filesandordirs; Name: "{localappdata}\RANGuard"
