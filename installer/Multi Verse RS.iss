[Setup]
AppName=Multi Verse RS
AppVersion=2.1.5
DefaultDirName={autopf}\Multi Verse RS
DefaultGroupName=Multi Verse RS
OutputDir=..\dist\installer
OutputBaseFilename=MultiVerseRS_v2.1.5_Setup
LicenseFile=..\LICENSE
SetupIconFile=..\assets\icons\app_icon.ico
UninstallDisplayIcon={app}\Multi Verse RS.exe
Compression=lzma
SolidCompression=yes
PrivilegesRequired=lowest

[Files]
Source: "..\dist\Multi Verse RS\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Multi Verse RS"; Filename: "{app}\Multi Verse RS.exe"; IconFilename: "{app}\assets\icons\app_icon.ico"
Name: "{autodesktop}\Multi Verse RS"; Filename: "{app}\Multi Verse RS.exe"; IconFilename: "{app}\assets\icons\app_icon.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create Desktop shortcut / Tạo biểu tượng trên Desktop"; GroupDescription: "Additional options / Tùy chọn thêm:"

[Run]
Filename: "{app}\Multi Verse RS.exe"; Description: "Launch Multi Verse RS / Khởi chạy Multi Verse RS"; Flags: nowait postinstall skipifsilent
