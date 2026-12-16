; Trackbane Windows installer (Inno Setup 6+)
; Build (from repository root, after the release build and packaging steps):
;   ISCC.exe /DAppVersion=0.1.0 /DSourceDir=<abs path to dist> /DOutputDir=<abs path to dist> installer\trackbane.iss

#ifndef AppVersion
  #define AppVersion "0.3.0"
#endif

#ifndef SourceDir
  #define SourceDir "..\dist"
#endif

#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
; Fixed application id: keep it stable across releases so upgrades work.
AppId={{7D3C1E2A-9B64-4F0B-8B7E-2A5C6D1E9F31}
AppName=Trackbane
AppVersion={#AppVersion}
AppVerName=Trackbane {#AppVersion}
AppPublisher=Trackbane
AppPublisherURL=https://github.com/fighxy/trackbane
AppSupportURL=https://github.com/fighxy/trackbane/issues
AppUpdatesURL=https://github.com/fighxy/trackbane/releases
DefaultDirName={autopf}\Trackbane
DefaultGroupName=Trackbane
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename=Trackbane-Setup-{#AppVersion}
SetupIconFile=..\crates\tb-app\trackbane.ico
Compression=lzma2/ultra
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=admin
UninstallDisplayName=Trackbane
UninstallDisplayIcon={app}\trackbane-ui.exe
LicenseFile=..\LICENSE

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\trackbane-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\trackbane.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\WINTUN-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#SourceDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\data\trackerdb.bin"; DestDir: "{app}\data"; Flags: ignoreversion
Source: "{#SourceDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\Trackbane"; Filename: "{app}\trackbane-ui.exe"; WorkingDir: "{app}"
Name: "{group}\Trackbane CLI"; Filename: "{cmd}"; Parameters: "/k cd /d ""{app}"""; WorkingDir: "{app}"; Comment: "Open a console in the Trackbane folder (trackbane.exe ...)"
Name: "{autodesktop}\Trackbane"; Filename: "{app}\trackbane-ui.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\trackbane-ui.exe"; Description: "Launch Trackbane"; Flags: nowait postinstall skipifsilent
Filename: "{app}\README.md"; Description: "Open README"; Flags: shellexec nowait postinstall skipifsilent unchecked

[UninstallDelete]
Type: filesandordirs; Name: "{app}\data"
