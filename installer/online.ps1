$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Net.Http
[System.Windows.Forms.Application]::EnableVisualStyles()
function RequestToken {
    $f=New-Object Windows.Forms.Form
    $f.Text='Private GitHub release'; $f.Width=520; $f.Height=200
    $f.StartPosition='CenterScreen'; $f.FormBorderStyle='FixedDialog'; $f.MaximizeBox=$false; $f.MinimizeBox=$false
    $l=New-Object Windows.Forms.Label; $l.SetBounds(12,12,480,60)
    $l.Text='Enter a fine-grained GitHub token for Akai-Sin/FileLock, Contents: read-only. It is used only for this download and is not saved.'
    $t=New-Object Windows.Forms.TextBox; $t.SetBounds(12,78,480,25); $t.UseSystemPasswordChar=$true
    $ok=New-Object Windows.Forms.Button; $ok.Text='Download'; $ok.SetBounds(298,112,94,30); $ok.DialogResult='OK'
    $cancel=New-Object Windows.Forms.Button; $cancel.Text='Cancel'; $cancel.SetBounds(398,112,94,30); $cancel.DialogResult='Cancel'
    $f.Controls.AddRange(@($l,$t,$ok,$cancel)); $f.AcceptButton=$ok; $f.CancelButton=$cancel
    try { if ($f.ShowDialog() -ne 'OK') { return $null }; return $t.Text.Trim() } finally { $t.Clear(); $f.Dispose() }
}
function GetResponse($uri,$token,$accept) {
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,[uri]$uri)
    try {
        $request.Headers.UserAgent.ParseAdd('FileLock-Setup/1.0')
        $request.Headers.Accept.ParseAdd($accept)
        if ($token) {
            if (([uri]$uri).Host -ne 'api.github.com') { throw 'Credentials refused for non-API host.' }
            $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
        }
        return $client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    } finally { $request.Dispose() }
}
function ReadLimited($response,[long]$limit) {
    if ([int]$response.StatusCode -ne 200) { throw 'GitHub download failed.' }
    if ($response.Content.Headers.ContentLength -gt $limit) { throw 'Unexpected download size.' }
    $stream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    $memory=New-Object IO.MemoryStream
    try {
        $buffer=New-Object byte[] 65536
        while (($n=$stream.Read($buffer,0,$buffer.Length)) -gt 0) {
            if ($memory.Length+$n -gt $limit) { throw 'Download exceeds size limit.' }
            $memory.Write($buffer,0,$n)
        }
        return ,$memory.ToArray()
    } finally { $stream.Dispose(); $memory.Dispose() }
}
$client=$null; $response=$null; $token=$null; $verified=$false
try {
    if ($ReleaseTag -notmatch '^preview-[0-9]+-[0-9]+$' -or $ExpectedHash -notmatch '^[0-9a-fA-F]{64}$') { throw 'Invalid embedded release information.' }
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $handler=New-Object Net.Http.HttpClientHandler; $handler.AllowAutoRedirect=$false; $handler.UseCookies=$false
    $client=[Net.Http.HttpClient]::new($handler); $client.Timeout=[TimeSpan]::FromMinutes(3)
    $base='https://api.github.com/repos/Akai-Sin/FileLock/releases'
    $uri="$base/tags/$ReleaseTag"
    $response=GetResponse $uri $null 'application/vnd.github+json'
    if ([int]$response.StatusCode -in @(401,403,404)) {
        $response.Dispose(); $response=$null
        $token=RequestToken
        if (-not $token) { exit 0 }
        $response=GetResponse $uri $token 'application/vnd.github+json'
    }
    [byte[]]$metadata=ReadLimited $response 2097152
    $release=[Text.Encoding]::UTF8.GetString($metadata) | ConvertFrom-Json
    $response.Dispose(); $response=$null
    if ($release.tag_name -ne $ReleaseTag -or $release.draft -or -not $release.prerelease) { throw 'Unexpected release.' }
    $assets=@($release.assets | Where-Object { $_.name -ceq 'FileLock.exe' -and $_.state -eq 'uploaded' })
    if ($assets.Count -ne 1 -or "$($assets[0].id)" -notmatch '^[0-9]+$' -or $assets[0].size -lt 2 -or $assets[0].size -gt 134217728) { throw 'Missing or invalid release asset.' }
    $response=GetResponse "$base/assets/$($assets[0].id)" $token 'application/octet-stream'
    $token=$null
    if ([int]$response.StatusCode -in @(301,302,303,307,308)) {
        $location=$response.Headers.Location
        if (-not $location.IsAbsoluteUri -or $location.Scheme -ne 'https' -or -not $location.IsDefaultPort -or $location.UserInfo -or $location.Host -notin @('release-assets.githubusercontent.com','objects.githubusercontent.com','github-releases.githubusercontent.com')) { throw 'Unexpected release download redirect.' }
        $response.Dispose(); $response=$null
        $response=GetResponse $location.AbsoluteUri $null 'application/octet-stream'
    }
    [byte[]]$FileLockOnlinePayload=ReadLimited $response 134217728
    if ($FileLockOnlinePayload.Length -ne $assets[0].size -or $FileLockOnlinePayload[0] -ne 77 -or $FileLockOnlinePayload[1] -ne 90) { throw 'Invalid executable payload.' }
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $actual=[BitConverter]::ToString($sha.ComputeHash($FileLockOnlinePayload)).Replace('-','') } finally { $sha.Dispose() }
    if ($actual -ne $ExpectedHash) { throw 'SHA-256 verification failed. Nothing will be installed.' }
    $verified=$true
} catch {
    # Do not show raw HTTP exception details (which could contain a signed URL).
    [void][Windows.Forms.MessageBox]::Show('Could not download and verify the pinned GitHub release. Check connection and repository access, or use the offline installer from the same release. Nothing was installed.','FileLock Setup','OK','Error')
} finally {
    $token=$null
    if ($null -ne $response) { $response.Dispose() }
    if ($null -ne $client) { $client.Dispose() }
}
if (-not $verified) { exit 1 }
