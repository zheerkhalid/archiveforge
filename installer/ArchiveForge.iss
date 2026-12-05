; ArchiveForge installer (Inno Setup 6). Per-user: no administrator rights needed.

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
; The folder that holds the release build (scripts\package.ps1 passes CARGO_TARGET_DIR\release).
#ifndef BinDir
  #define BinDir "..\target\release"
#endif

[Setup]
AppId={{9D3A6C42-5E1B-4F87-A2C9-7B04E8D15F63}
AppName=ArchiveForge
AppVersion={#AppVersion}
AppVerName=ArchiveForge {#AppVersion}
AppPublisher=Zheer Khalid
AppPublisherURL=https://zheer.dev
AppSupportURL=https://github.com/zheerkhalid/archiveforge
AppUpdatesURL=https://github.com/zheerkhalid/archiveforge/releases
DefaultDirName={autopf}\ArchiveForge
DefaultGroupName=ArchiveForge
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=ArchiveForge-Setup
SetupIconFile=..\res\archiveforge.ico
UninstallDisplayIcon={app}\ArchiveForge.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
LicenseFile=..\LICENSE
VersionInfoVersion={#AppVersion}
VersionInfoCompany=Zheer Khalid (zheer.dev)
VersionInfoDescription=ArchiveForge Setup

[Tasks]
; All off by default: nothing in Explorer changes unless you ask for it.
Name: "contextmenu"; Description: "Add an ""ArchiveForge"" submenu to the Explorer right-click menu (Extract here, Extract to a folder, Add to .zip / .7z, Test)"; GroupDescription: "Explorer (only for your Windows account):"; Flags: unchecked
Name: "contextmenu\email"; Description: "Include ""Compress to .zip and email"""; Flags: unchecked
Name: "openwith"; Description: "Offer ArchiveForge in ""Open with"" for archive files (your current default program stays the default)"; GroupDescription: "Explorer (only for your Windows account):"; Flags: unchecked
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#BinDir}\ArchiveForge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\NOTICE"; DestDir: "{app}"; DestName: "NOTICE.txt"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; DestName: "CHANGELOG.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\ArchiveForge"; Filename: "{app}\ArchiveForge.exe"
Name: "{group}\Uninstall ArchiveForge"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ArchiveForge"; Filename: "{app}\ArchiveForge.exe"; Tasks: desktopicon

[Run]
; The program writes the entries itself (HKCU\Software\Classes), the same
; way its Settings page does.
Filename: "{app}\ArchiveForge.exe"; Parameters: "{code:IntegrationArgs}"; Flags: runhidden; Check: WantsIntegration
Filename: "{app}\ArchiveForge.exe"; Description: "{cm:LaunchProgram,ArchiveForge}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Remove the entries however they were added (installer task or Settings).
Filename: "{app}\ArchiveForge.exe"; Parameters: "--unregister-menu"; Flags: runhidden; RunOnceId: "ArchiveForgeMenu"

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\ArchiveForge\inbox"
Type: filesandordirs; Name: "{localappdata}\ArchiveForge\temp"
Type: files; Name: "{localappdata}\ArchiveForge\settings.json"
Type: dirifempty; Name: "{localappdata}\ArchiveForge"

[Code]
function WantsIntegration: Boolean;
begin
  Result := WizardIsTaskSelected('contextmenu') or WizardIsTaskSelected('openwith');
end;

function IntegrationArgs(Param: String): String;
begin
  Result := '';
  if WizardIsTaskSelected('contextmenu') then
    Result := Result + ' --register-menu';
  if WizardIsTaskSelected('contextmenu\email') then
    Result := Result + ' --email';
  if WizardIsTaskSelected('openwith') then
    Result := Result + ' --open-with';
end;
