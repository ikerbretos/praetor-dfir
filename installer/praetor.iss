; Script de Inno Setup 6 para PRAETOR DFIR
#define MyAppName "PRAETOR DFIR"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "PRAETOR DFIR Project"
#define MyAppURL "https://github.com/ikerbretos/praetor-dfir"

[Setup]
AppId={{7E8E6E74-4A1E-4D17-9F1A-8B4F2C90D102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={autopf}\PRAETOR-DFIR
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=PRAETOR-DFIR-Setup
SetupIconFile=praetor.ico
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\PRAETOR-DFIR-bundle\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{localappdata}\PRAETOR-DFIR\cases"
Name: "{localappdata}\PRAETOR-DFIR\tools"
Name: "{localappdata}\PRAETOR-DFIR\logs"
Name: "{localappdata}\PRAETOR-DFIR\plugins\custom"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\installer\launcher.py"""; WorkingDir: "{app}"; IconFilename: "{app}\installer\praetor.ico"
Name: "{group}\Carpeta de Datos (Casos y Herramientas)"; Filename: "{localappdata}\PRAETOR-DFIR"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\installer\launcher.py"""; WorkingDir: "{app}"; IconFilename: "{app}\installer\praetor.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\installer\launcher.py"""; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
