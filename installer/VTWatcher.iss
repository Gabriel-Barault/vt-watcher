; VT Watcher installer (Inno Setup 6). Build it with installer\build.ps1.
; Per-user install: no admin rights, goes to %LOCALAPPDATA%\Programs\VT Watcher.
#define AppName "VT Watcher"
#define AppExe "VTWatcher.exe"
#define AppVersion GetVersionNumbersString("..\publish\" + AppExe)

[Setup]
; Never change AppId: it is how updates and the uninstaller recognise an existing install.
AppId={{6C0B9C4E-2B52-4E0B-9B57-5D3B6E1F7A21}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName}
AppPublisher={#AppName}
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\{#AppName}
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir=..\dist
OutputBaseFilename=VTWatcher-Setup
SetupIconFile=..\app.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
WizardStyle=modern
; Default is 120%, which ran behind the taskbar on a small screen at 250% scaling.
WizardSizePercent=100
Compression=lzma2
SolidCompression=yes
; The app has no window to close while it sits in the tray, so StopApp below handles it.
CloseApplications=no
ShowLanguageDialog=auto

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[CustomMessages]
en.AppComment=Scans new downloads with VirusTotal
fr.AppComment=Analyse les nouveaux téléchargements avec VirusTotal
en.DeleteData=Also delete your VT Watcher settings, API key, scan history and quarantined files?%n%nChoose No if you plan to reinstall.
fr.DeleteData=Supprimer aussi vos paramètres, votre clé API, l'historique et les fichiers en quarantaine ?%n%nChoisissez Non si vous pensez réinstaller VT Watcher.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "..\publish\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "{cm:AppComment}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "{cm:AppComment}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{%TEMP}\.net\VTWatcher"

[Code]
const
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';

procedure StopApp();
var
  Code: Integer;
begin
  { Ask nicely first so the tray icon is removed; force only what is left (e.g. an old portable copy). }
  if FileExists(ExpandConstant('{app}\{#AppExe}')) then
  begin
    Exec(ExpandConstant('{app}\{#AppExe}'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
    Sleep(1500);
  end;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(500);
end;

var
  Installed: Boolean;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    Installed := True;
end;

procedure DeinitializeSetup();
var
  Code: Integer;
  Args: String;
begin
  { Update started by the app itself: bring it back, also when the update failed, or nothing would be watching. }
  if ExpandConstant('{param:RELAUNCH|0}') = '1' then
  begin
    Args := '--startup';
    if Installed then
      Args := Args + ' --updated';
    Exec(ExpandConstant('{localappdata}\Programs\{#AppName}\{#AppExe}'), Args, '', SW_SHOWNORMAL, ewNoWait, Code);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopApp();
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopApp();
    Exec(ExpandConstant('{app}\{#AppExe}'), '--forget', '', SW_HIDE, ewWaitUntilTerminated, Code);
    { The app registers its own startup entry, so it has to be removed by hand. }
    RegDeleteValue(HKEY_CURRENT_USER, RunKey, 'VTWatcherApp');
    RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, 'Software\Classes\*\shell\VTWatcher');
    RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, 'Software\Classes\AppUserModelId\VTWatcher.App');
    RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, 'Software\Classes\vtwatcher');
    if SuppressibleMsgBox(CustomMessage('DeleteData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      DelTree(ExpandConstant('{localappdata}\VTWatcherApp'), True, True, True);
  end;
end;
