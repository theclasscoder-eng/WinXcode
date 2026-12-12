; Inno Setup script for the WinXcode installer.
;
;   ISCC.exe /DAppVersion=0.2.0 /DSourceDir=C:\path\to\staging /DOutputDir=C:\out packaging\inno\winxcode.iss
;
; SourceDir is the folder `cmake --install` produced (bin\winx.exe, bin\winxcode.exe, ...).
; The installer is per-user by default, so it needs no administrator rights.

#ifndef AppVersion
  #error Pass /DAppVersion=x.y.z
#endif
#ifndef SourceDir
  #error Pass /DSourceDir=<install staging folder>
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif

[Setup]
AppId={{6F0F7B26-3C0E-4C4C-9A73-5C9B1C0D5E21}
AppName=WinXcode
AppVersion={#AppVersion}
AppPublisher=WinXcode
AppPublisherURL=https://github.com/theclasscoder-eng/WinXcode
AppSupportURL=https://github.com/theclasscoder-eng/WinXcode/issues
AppUpdatesURL=https://github.com/theclasscoder-eng/WinXcode/releases
DefaultDirName={autopf}\WinXcode
DefaultGroupName=WinXcode
DisableProgramGroupPage=yes
LicenseFile={#SourceDir}\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=WinXcode-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
UninstallDisplayIcon={app}\bin\winxcode.exe
WizardStyle=modern

[Tasks]
Name: "addtopath"; Description: "Add the winx command to PATH"; GroupDescription: "Command line:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\bin\*"; DestDir: "{app}\bin"; Flags: ignoreversion recursesubdirs
Source: "{#SourceDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\WinXcode"; Filename: "{app}\bin\winxcode.exe"
Name: "{group}\Uninstall WinXcode"; Filename: "{uninstallexe}"
Name: "{autodesktop}\WinXcode"; Filename: "{app}\bin\winxcode.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\bin\winxcode.exe"; Description: "Start WinXcode"; Flags: nowait postinstall skipifsilent

[Code]
// PATH lives in HKCU for a per-user install and in HKLM for an all-users one.
function PathRoot(): Integer;
begin
  if IsAdminInstallMode then Result := HKEY_LOCAL_MACHINE else Result := HKEY_CURRENT_USER;
end;

function PathKey(): String;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function PathContains(const Entry: String): Boolean;
var
  Existing: String;
begin
  Result := False;
  if RegQueryStringValue(PathRoot(), PathKey(), 'Path', Existing) then
    Result := Pos(';' + Lowercase(Entry) + ';', ';' + Lowercase(Existing) + ';') > 0;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Existing, Entry: String;
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
  begin
    Entry := ExpandConstant('{app}\bin');
    if not PathContains(Entry) then
    begin
      if not RegQueryStringValue(PathRoot(), PathKey(), 'Path', Existing) then Existing := '';
      if (Existing <> '') and (Copy(Existing, Length(Existing), 1) <> ';') then Existing := Existing + ';';
      RegWriteExpandStringValue(PathRoot(), PathKey(), 'Path', Existing + Entry);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Existing, Entry: String;
  At: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    Entry := ExpandConstant('{app}\bin');
    if RegQueryStringValue(PathRoot(), PathKey(), 'Path', Existing) then
    begin
      // Remove the entry together with one neighbouring separator.
      At := Pos(';' + Lowercase(Entry), Lowercase(Existing));
      if At > 0 then
        Delete(Existing, At, Length(Entry) + 1)
      else
      begin
        At := Pos(Lowercase(Entry) + ';', Lowercase(Existing));
        if At > 0 then
          Delete(Existing, At, Length(Entry) + 1)
        else if CompareText(Existing, Entry) = 0 then
          Existing := '';
      end;
      RegWriteExpandStringValue(PathRoot(), PathKey(), 'Path', Existing);
    end;
  end;
end;
