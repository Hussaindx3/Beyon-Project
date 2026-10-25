; RAN Guard installer, built with Inno Setup 7 or 6 (free): packaging\build_installer.bat
; Per-user install: no administrator rights, nothing changes for other users of the computer.
; Build RAN Guard.exe first (packaging\build_exe.bat): this script packs build\dist\RAN Guard.

#define AppName "RAN Guard"
#define AppVersion "1.3.1"
#define AppExe "RAN Guard.exe"

[Setup]
AppId={{8C1F0E3A-5B7D-4E2A-9C41-2F6D7B3A9E10}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Husain Abdulla
AppComments=Scans files before they open (real type, macros, content rules, Windows Defender) and every new download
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
; An update replaces RAN Guard.exe while the Downloads watcher may be running: close it first
; (and see PrepareToInstall below: on 25 Oct this alone did not stop the watcher, finding F-21)
CloseApplications=force
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "..\build\dist\RAN Guard\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autoprograms}\Check a link (RAN Guard)"; Filename: "{app}\{#AppExe}"; Parameters: "--link"

[Run]
; Adds "Scan with RAN Guard" to the right-click menu, registers the Office, PDF and ZIP types and
; starts the Downloads watcher at every sign-in of this user
Filename: "{app}\{#AppExe}"; Parameters: "--install"; StatusMsg: "Adding RAN Guard to Windows..."; Flags: waituntilterminated
; Windows lets only the user choose default programs: offer the settings page at the end
Filename: "ms-settings:defaultapps"; Description: "Open Default apps to turn RAN Guard on for Office, PDF and ZIP files"; Flags: postinstall shellexec skipifsilent nowait
; The watcher starts by itself at the next sign-in; this starts it now as well
Filename: "{app}\{#AppExe}"; Parameters: "--watch"; Description: "Start watching the Downloads folder now"; Flags: postinstall skipifsilent nowait

[UninstallRun]
; Removes the right-click entry, the file types, the Default apps entry and the start at sign-in
Filename: "{app}\{#AppExe}"; Parameters: "--uninstall"; RunOnceId: "RANGuardUninstall"; Flags: waituntilterminated
; Stops the running watcher (and any open RAN Guard window), so its files can be removed
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM ""{#AppExe}"""; RunOnceId: "RANGuardStop"; Flags: runhidden waituntilterminated

[Code]
// Before any file is copied, stop every RAN Guard of this user, the Downloads watcher included: Windows does not
// let a running program be replaced. On 25 Oct the update from 1.2.0 to 1.3.0 stopped with "DeleteFile failed;
// code 5. Access is denied" on RAN Guard.exe although CloseApplications=force was set (finding F-21). The last
// step of the installer starts the watcher again.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM "{#AppExe}"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

[UninstallDelete]
; The log folder (%LOCALAPPDATA%\RANGuard)
Type: filesandordirs; Name: "{localappdata}\RANGuard"
