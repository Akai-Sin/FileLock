$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()
$caption = 'FileLock Setup (Rust Preview)'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FileLockRustPreviewB57D0C70'
function Tell($text, $icon = 'Information') {
    [void][System.Windows.Forms.MessageBox]::Show($text,$caption,'OK',$icon)
}
# No script files are installed; the uninstall command is stored under HKCU.
# It reads only our registration and removes exact matching files, never a tree.
$uninstall = @'
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
$key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FileLockRustPreviewB57D0C70'
try {
    $r=Get-ItemProperty -LiteralPath $key
    if ([System.Windows.Forms.MessageBox]::Show('Remove FileLock Rust Preview? Data and other files will be kept.','FileLock','YesNo','Question') -ne 'Yes') { exit 0 }
    $app=Join-Path $r.InstallLocation 'FileLock.exe'
    $expected=[IO.Path]::GetFullPath($r.InstallLocation)
    if ([IO.Path]::GetFileName($expected) -ne 'FileLock-Preview') { throw 'Unexpected installation directory.' }
    if (Test-Path -LiteralPath $app) {
        $cursor=[IO.DirectoryInfo]::new($expected)
        while ($null -ne $cursor) {
            if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Installation directory has a reparse-point ancestor.' }
            $cursor=$cursor.Parent
        }
        $f=Get-Item -LiteralPath $app -Force
        if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash -ne $r.PayloadHash) { throw 'Installed executable changed. No executable was removed.' }
        Remove-Item -LiteralPath $app -ErrorAction Stop
    }
    foreach ($kind in @('Menu','Desktop')) {
        $p=$r.($kind+'Link'); $h=$r.($kind+'Hash')
        $folder=if ($kind -eq 'Menu') { [Environment]::GetFolderPath('Programs') } else { [Environment]::GetFolderPath('DesktopDirectory') }
        if ($p -ne (Join-Path $folder 'FileLock Rust Preview.lnk')) { continue }
        if ($p -and $h -and (Test-Path -LiteralPath $p -PathType Leaf)) {
            $f=Get-Item -LiteralPath $p -Force
            if (-not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -eq $h) { Remove-Item -LiteralPath $p }
        }
    }
    Remove-Item -LiteralPath $key
    # Directory intentionally kept; even empty folders are not recursively removed.
    [void][System.Windows.Forms.MessageBox]::Show('FileLock preview removed. Installation folder and other data were kept.','FileLock')
} catch { [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'FileLock uninstall','OK','Error'); exit 1 }
'@
$createdApp=$false; $createdKey=$false; $links=@(); $app=$null
try {
    # Read embedded bytes before the Rust parent waits. No temp executable is used.
    if (Test-Path Variable:FileLockOnlinePayload) {
        [byte[]]$payload=$FileLockOnlinePayload
        Remove-Variable FileLockOnlinePayload
    } else {
        $stream=New-Object IO.MemoryStream
        [Console]::OpenStandardInput().CopyTo($stream)
        [byte[]]$payload=$stream.ToArray(); $stream.Dispose()
    }
    if ($payload.Length -lt 2 -or $payload[0] -ne 77 -or $payload[1] -ne 90) { throw 'Invalid embedded executable.' }
    if (Test-Path -LiteralPath $key) { throw 'A Rust preview is already registered. Uninstall it first in Windows Settings.' }
    if ([System.Windows.Forms.MessageBox]::Show('Experimental Rust preview: only non-destructive backup and restore-copy are implemented; full folder locking and protection are not implemented. Use only test data. Install in a separate folder?', $caption,'YesNo','Warning') -ne 'Yes') { exit 0 }
    $dialog=New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description='Choose parent folder. Setup creates FileLock-Preview inside it.'
    $dialog.ShowNewFolderButton=$true
    $default=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs'
    if ([IO.Directory]::Exists($default)) { $dialog.SelectedPath=$default } else { $dialog.SelectedPath=[Environment]::GetFolderPath('LocalApplicationData') }
    try { if ($dialog.ShowDialog() -ne 'OK') { exit 0 }; $parent=$dialog.SelectedPath } finally { $dialog.Dispose() }
    $dest=Join-Path $parent 'FileLock-Preview'
    $app=Join-Path $dest 'FileLock.exe'
    # Reject reparse point ancestors (local installation only).
    $root=[IO.Path]::GetPathRoot($dest)
    if ($root.StartsWith('\\')) { throw 'Choose a local drive.' }
    $cursor=[IO.DirectoryInfo]::new($parent)
    while ($null -ne $cursor) {
        if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Choose a folder without junctions or symbolic links.' }
        $cursor=$cursor.Parent
    }
    if (Test-Path -LiteralPath $dest) { throw 'FileLock-Preview already exists here. Choose a different parent or an empty new parent folder.' }
    if ([System.Windows.Forms.MessageBox]::Show("Install to:`n$dest",$caption,'YesNo','Question') -ne 'Yes') { exit 0 }
    $desktop=[System.Windows.Forms.MessageBox]::Show('Create a Desktop shortcut?', $caption,'YesNo','Question') -eq 'Yes'
    $menuLink=Join-Path ([Environment]::GetFolderPath('Programs')) 'FileLock Rust Preview.lnk'
    $desktopLink=Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'FileLock Rust Preview.lnk'
    if ((Test-Path -LiteralPath $menuLink) -or ($desktop -and (Test-Path -LiteralPath $desktopLink))) { throw 'A preview shortcut already exists. Setup will not overwrite it.' }
    New-Item -ItemType Directory -Path $dest -ErrorAction Stop | Out-Null
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $hash=[BitConverter]::ToString($sha.ComputeHash($payload)).Replace('-','') } finally { $sha.Dispose() }
    $fs=[IO.File]::Open($app,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $createdApp=$true
    try { $fs.Write($payload,0,$payload.Length); $fs.Flush($true) } finally { $fs.Dispose() }
    if ((Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash -ne $hash) { throw 'Installed file failed integrity verification.' }
    $shell=New-Object -ComObject WScript.Shell
    function Shortcut($p) {
        # Record before Save to allow cleanup after a partially successful Save.
        $script:links+= $p
        $s=$shell.CreateShortcut($p); $s.TargetPath=$app; $s.WorkingDirectory=$dest; $s.Save()
        (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
    }
    $mh=Shortcut $menuLink; $dh=''
    if ($desktop) { $dh=Shortcut $desktopLink } else { $desktopLink='' }
    $cmd='"'+(Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe')+'" -NoProfile -STA -WindowStyle Hidden -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($uninstall))
    New-Item -Path $key -ErrorAction Stop | Out-Null; $createdKey=$true
    $properties=@{DisplayName='FileLock (Rust Preview)';InstallLocation=$dest;DisplayIcon=$app;UninstallString=$cmd;PayloadHash=$hash;MenuLink=$menuLink;MenuHash=$mh;DesktopLink=$desktopLink;DesktopHash=$dh}
    foreach ($p in $properties.GetEnumerator()) { New-ItemProperty -LiteralPath $key -Name $p.Key -Value $p.Value -PropertyType String | Out-Null }
    New-ItemProperty -LiteralPath $key -Name NoModify -Value 1 -PropertyType DWord | Out-Null
    New-ItemProperty -LiteralPath $key -Name NoRepair -Value 1 -PropertyType DWord | Out-Null
    Tell "Installed successfully:`n$app`n`nUninstall from Windows Settings."
    exit 0
} catch {
    $message=$_.Exception.Message
    # Only files created by this attempt; never remove directory trees or existing data.
    if ($createdKey) { Remove-Item -LiteralPath $key -ErrorAction SilentlyContinue }
    foreach ($link in $links) { Remove-Item -LiteralPath $link -ErrorAction SilentlyContinue }
    if ($createdApp) { Remove-Item -LiteralPath $app -ErrorAction SilentlyContinue }
    Tell "Installation failed: $message`nAny created folder is retained. Check the destination before retrying." 'Error'
    exit 1
}
