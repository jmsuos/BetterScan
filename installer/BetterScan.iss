; Installer voor BetterScan (Inno Setup 6).
; Wordt gebouwd door .github/workflows/release.yml:
;   iscc /DAppVersion=1.0.0 /DSourceDir=..\publish installer\BetterScan.iss
;
; Installeert niets dat op de achtergrond draait: geen service, geen autostart, geen geplande taak.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\publish"
#endif

[Setup]
AppId={{6F0B7E2A-9C1D-4B3E-8F5A-2D7C9E4B1A63}
AppName=BetterScan
AppVersion={#AppVersion}
AppVerName=BetterScan {#AppVersion}
AppPublisher=BetterScan
AppPublisherURL=https://github.com/jmsuos/betterscan
AppSupportURL=https://github.com/jmsuos/betterscan/issues
AppUpdatesURL=https://github.com/jmsuos/betterscan/releases
DefaultDirName={autopf}\BetterScan
DefaultGroupName=BetterScan
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\BetterScan.exe
UninstallDisplayName=BetterScan
SetupIconFile=..\src\BetterScan.App\Assets\app.ico
OutputDir=..\out
VersionInfoProductName=BetterScan
VersionInfoProductTextVersion={#AppVersion}
VersionInfoTextVersion={#AppVersion}
VersionInfoCompany=BetterScan
VersionInfoCopyright=Copyright (c) 2026 J.M. Suos - MIT License
VersionInfoDescription=BetterScan installer
LicenseFile=..\LICENSE
InfoBeforeFile=..\PRIVACY.md
OutputBaseFilename=BetterScan-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=commandline
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "dutch"; MessagesFile: "compiler:Languages\Dutch.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "clipath"; Description: "Opdrachtregelprogramma 'bscan' aan PATH toevoegen"; GroupDescription: "Extra:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\BetterScan.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\bscan.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; DestName: "LEESMIJ.md"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\PRIVACY.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\BetterScan"; Filename: "{app}\BetterScan.exe"
Name: "{group}\BetterScan verwijderen"; Filename: "{uninstallexe}"
Name: "{autodesktop}\BetterScan"; Filename: "{app}\BetterScan.exe"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: clipath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\BetterScan.exe"; Description: "{cm:LaunchProgram,BetterScan}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
; Verkenner-menu ("Scannen met BetterScan") weghalen, als de gebruiker dat had aangezet
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Classes\*\shell\BetterScan"" /f"; Flags: runhidden; RunOnceId: "DelCtxFile"
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Classes\Directory\shell\BetterScan"" /f"; Flags: runhidden; RunOnceId: "DelCtxDir"
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Classes\Drive\shell\BetterScan"" /f"; Flags: runhidden; RunOnceId: "DelCtxDrive"

[Code]
function NeedsAddPath(Dir: string): Boolean;
var
  Paths: string;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Paths) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') = 0;
end;

procedure RemovePath(Dir: string);
var
  Paths: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Paths) then exit;
  P := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';');
  if P = 0 then exit;
  if P = 1 then
    Delete(Paths, 1, Length(Dir) + 1)   // eerste item: map + volgende ';'
  else
    Delete(Paths, P - 1, Length(Dir) + 1);  // ';' ervoor + map
  RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Paths);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: string;
begin
  if CurUninstallStep = usUninstall then
    RemovePath(ExpandConstant('{app}'));
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{localappdata}\BetterScan');
    if DirExists(DataDir) and not UninstallSilent then
      if MsgBox('Ook de databases, quarantaine en scanrapporten verwijderen?' + #13#10 + DataDir + #13#10#13#10 +
                'Let op: bestanden in quarantaine zijn dan definitief weg.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
  end;
end;
