# The block page root on Windows (docs/specs/p4b-proxy.md 15.9, Plan.md T-208): the .crt goes into the Local Machine's
# "Trusted Root Certification Authorities" (the guide's wizard, done with certutil), judged with curl.exe and
# Invoke-WebRequest (Schannel), Edge, Chrome and Firefox. Windows PowerShell 5.1 runs it, so it is ASCII.
#
# -Fetch is the script calling itself: one Invoke-WebRequest in a process of its own, because one process keeps its
# connections and its Schannel sessions, and an answer after the removal could then be one of before it.
param([string]$Fetch = '')

# First, before anything else runs: this installs a test root certificate.
if ($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    [Console]::Error.WriteLine('ostrust: refused: this script installs a test root certificate and runs only on a GitHub-hosted runner')
    exit 3
}

$ProgressPreference = 'SilentlyContinue'
if ($Fetch) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    try {
        $null = Invoke-WebRequest -UseBasicParsing -Uri $Fetch -TimeoutSec 20
        exit 0
    } catch {
        $e = $_.Exception
        while ($e) { Write-Output $e.Message; $e = $e.InnerException }
        exit 1
    }
}

# Native programs write to stderr in normal runs; each exit status is looked at by name instead.
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..\..')
$W = Join-Path $env:RUNNER_TEMP ('ostrust-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $W -ErrorAction Stop
$D = Join-Path $W 'run'
$T = Join-Path $W 'ostrust.exe'
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$serve = $null
$thumb = ''

function Stop-Tree([int]$Id) { & taskkill.exe /T /F /PID $Id 2>&1 | Out-Null }

# Invoke-Bounded runs a program that ends by itself and returns its exit status, with its two outputs in $Log.
function Invoke-Bounded([string]$Exe, [string[]]$ArgList, [string]$Log) {
    $p = Start-Process -FilePath $Exe -ArgumentList $ArgList -PassThru -NoNewWindow -RedirectStandardOutput "$Log.out" -RedirectStandardError "$Log.err"
    $null = $p.Handle
    if (-not $p.WaitForExit(40000)) { Stop-Tree $p.Id }
    $p.WaitForExit()
    Get-Content "$Log.out", "$Log.err" -ErrorAction SilentlyContinue | Set-Content $Log
    return [int]$p.ExitCode
}

function Get-Mark { return "$(& $T mark -dir $D)".Trim() }

function Add-Skip([string]$Client, [string]$Reason) { & $T record -dir $D -client $Client -case '*' -outcome skip -reason $Reason }

# Add-Step keeps a step of the guide in the results, by the exit status of the program that did it.
function Add-Step([string]$Name, [int]$Status, [string]$Log) {
    if ($Status -eq 0) {
        & $T record -dir $D -client step -case $Name -outcome ok
    } else {
        Get-Content $Log
        & $T record -dir $D -client step -case $Name -outcome failed -reason "exit status $Status"
    }
}

function Test-Curl($Case, [string]$Id, [string[]]$More) {
    $n = Get-Mark
    $log = Join-Path $W 'client.log'
    $argList = @('--silent', '--show-error', '--noproxy', '*', '--max-time', '20', '--resolve', "$($Case.Name):$($Case.Port):127.0.0.1") + $More + @("https://$($Case.Name):$($Case.Port)/")
    $rc = Invoke-Bounded $curl $argList $log
    & $T record -dir $D -client 'curl.exe' -version $curlVersion -case $Id -since $n -exit $rc -log $log
}

function Test-WebRequest($Case) {
    $n = Get-Mark
    $log = Join-Path $W 'client.log'
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Fetch', "https://$($Case.Name):$($Case.Port)/")
    $rc = Invoke-Bounded 'powershell.exe' $argList $log
    & $T record -dir $D -client 'invoke-webrequest' -version "PowerShell $($PSVersionTable.PSVersion)" -case $Case.Id -since $n -exit $rc -log $log
}

# Watch-Browser: a browser with no window has no exit status that says what it saw, and some never end, so it runs until
# the server has seen what it did and is then killed with everything that names its profile.
function Watch-Browser([string]$Client, [string]$Exe, [string]$Version, $Case, [string[]]$ArgList, [string]$ProfileDir) {
    $n = Get-Mark
    $p = Start-Process -FilePath $Exe -ArgumentList $ArgList -PassThru -RedirectStandardOutput "$ProfileDir.out" -RedirectStandardError "$ProfileDir.err"
    & $T record -dir $D -client $Client -version $Version -case $Case.Id -since $n -wait 40s -log "$ProfileDir.err"
    Stop-Tree $p.Id
    Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($ProfileDir) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Test-Chromium([string]$Client, [string]$Exe, [string]$Version, $Case) {
    $profileDir = Join-Path $W ('chromium-' + [guid]::NewGuid().ToString('N'))
    # The resolver rules send every name but ours nowhere, so nothing the browser asks for by itself leaves the machine.
    $argList = @('--headless', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
        '--disable-component-update', '--disable-sync', '--disable-default-apps', '--disable-extensions',
        "--user-data-dir=`"$profileDir`"", "--host-resolver-rules=`"$rules`"", '--enable-logging=stderr', '--dump-dom',
        "https://$($Case.Name):$($Case.Port)/")
    Watch-Browser $Client $Exe $Version $Case $argList $profileDir
}

# A new profile each time. user.js keeps it off the network and says nothing about certificates: Firefox takes the roots
# added to Windows by its default.
function Test-Firefox($Case) {
    $profileDir = Join-Path $W ('firefox-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $profileDir
    Copy-Item "$D\user.js" (Join-Path $profileDir 'user.js')
    $argList = @('-headless', '-no-remote', '-wait-for-browser', '-profile', "`"$profileDir`"", '-screenshot', "`"$profileDir\shot.png`"", "https://$($Case.Name):$($Case.Port)/")
    Watch-Browser 'firefox' $firefox $firefoxVersion $Case $argList $profileDir
}

function Invoke-Phase([string]$Phase) {
    $list = @($cases | Where-Object { $_.Phase -eq $Phase })
    if ($curlVersion) { foreach ($c in $list) { Test-Curl $c $c.Id @('--ssl-revoke-best-effort') } }
    foreach ($c in $list) { Test-WebRequest $c }
    if ($edgeVersion) { foreach ($c in $list) { Test-Chromium 'edge' $edge $edgeVersion $c } }
    if ($chromeVersion) { foreach ($c in $list) { Test-Chromium 'chrome' $chrome $chromeVersion $c } }
    if ($firefoxVersion) { foreach ($c in $list) { Test-Firefox $c } }
}

$code = 1
try {
    & go build -o $T ./tools/ostrust
    if ($LASTEXITCODE -ne 0) { throw 'ostrust: the build failed' }
    $serve = Start-Process -FilePath $T -ArgumentList @('serve', '-dir', "`"$D`"") -PassThru -NoNewWindow -RedirectStandardOutput "$W\serve.out" -RedirectStandardError "$W\serve.err"
    for ($i = 0; -not (Test-Path "$D\ready"); $i++) {
        if ($i -gt 150 -or $serve.HasExited) {
            Get-Content "$W\serve.err" -ErrorAction SilentlyContinue
            throw 'ostrust: the server did not start'
        }
        Start-Sleep -Milliseconds 200
    }
    $rules = "$(Get-Content "$D\resolver-rules")".Trim()
    # A leading empty line, in case the file does not end with one.
    Add-Content -Path $hostsPath -Value (@('') + @(Get-Content "$D\hosts")) -ErrorAction Stop
    $cases = @(Get-Content "$D\cases.tsv" | ForEach-Object { $f = $_ -split "`t"; [pscustomobject]@{ Id = $f[0]; Phase = $f[1]; Name = $f[2]; Port = $f[3] } })
    $crt = "$D\ctrlz-block-root.crt"

    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
    $chrome = Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'
    $firefox = Join-Path $env:ProgramFiles 'Mozilla Firefox\firefox.exe'
    $curlVersion = ''
    $edgeVersion = ''
    $chromeVersion = ''
    $firefoxVersion = ''
    if (Test-Path $curl) { $curlVersion = "$(& $curl --version | Select-Object -First 1)" } else { Add-Skip 'curl.exe' 'curl.exe is not on this image' }
    if (Test-Path $edge) { $edgeVersion = "Edge $((Get-Item $edge).VersionInfo.ProductVersion)" } else { Add-Skip 'edge' 'Microsoft Edge is not on this image' }
    if (Test-Path $chrome) { $chromeVersion = "Chrome $((Get-Item $chrome).VersionInfo.ProductVersion)" } else { Add-Skip 'chrome' 'Google Chrome is not on this image' }
    if (Test-Path $firefox) { $firefoxVersion = "Firefox $((Get-Item $firefox).VersionInfo.ProductVersion)" } else { Add-Skip 'firefox' 'Firefox is not on this image' }

    Invoke-Phase 'before'

    # The guide: Install Certificate, Local Machine, Trusted Root Certification Authorities. The Current User store asks
    # with a dialog that a runner cannot answer.
    $thumb = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($crt)).Thumbprint
    & certutil.exe -f -addstore Root $crt *> "$W\step.log"
    Add-Step 'install' $LASTEXITCODE "$W\step.log"

    Invoke-Phase 'installed'
    # The forged leaves that some client's constraint check does not cover: only a client seen to take one may open it (judge.go).
    Invoke-Phase 'limit'
    # Not judged: curl.exe as it comes, which checks revocation, on a private root with no revocation list.
    if ($curlVersion) { foreach ($c in @($cases | Where-Object { $_.Phase -eq 'note' })) { Test-Curl $c $c.Id @() } }

    # The guide: delete it from Trusted Root Certification Authorities.
    & certutil.exe -delstore Root $thumb *> "$W\step.log"
    Add-Step 'remove' $LASTEXITCODE "$W\step.log"

    Invoke-Phase 'removed'

    & $T verdict -dir $D -os windows
    $code = $LASTEXITCODE
} finally {
    if ($thumb -and (Test-Path "Cert:\LocalMachine\Root\$thumb")) { & certutil.exe -delstore Root $thumb | Out-Null }
    $kept = @(Get-Content $hostsPath | Where-Object { $_ -notmatch '# ostrust$' })
    Set-Content -Path $hostsPath -Value $kept
    if ($serve -and -not $serve.HasExited) { Stop-Tree $serve.Id; $serve.WaitForExit() }
    if (Test-Path "$D\ostrust.marker") { & $T clean -dir $D }
    Remove-Item -Recurse -Force $W -ErrorAction SilentlyContinue
}
exit $code
