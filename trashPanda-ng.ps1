#requires -Version 5.1
#trashPanda NG (next gen) by str0k1rch
#2024-03-31 (v1.0)  /  enhanced 2026
#
# A simple, single-file, hand-editable share digger. No modules, no dependencies.
# A lighter alternative to Snaffler that does NOT need a domain-joined host.
# Want it to hunt for something else? Just edit the regex strings below.

# Path to the text file listing network shares (UNC) and/or local drives.
param (
    [string]$shareListFile
)

#=====================  THE STRINGS - EDIT ME  ================================
# (?i) at the front of a pattern = case-insensitive. That one tag replaces all
# the [sS][pP] bracket juggling from v1, so KEY=, Password and ADMIN1 all match.

# Content worth a look. Swedish words included (losen / losenord / passord).
$searchStringPattern = '(?i)(sql ?-?sa\b|(uid|user id) ?= ?sa\b|key=|password|passwd|pwd=|pass=|connectionstrings?=|data source=[^;]+;[^\n]*(password|pwd)=|l[oö]senord|l[oö]sen|passord|mremote(ng)?|dokumentation|decapus|secret|client_?secret|api_?key|username=|anv[aä]ndarnamn=|cpassword=|net use .*/u(ser)?:|ConvertTo-SecureString .*-AsPlainText|AKIA[0-9A-Z]{16}|AccountKey=|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}|-----BEGIN ([A-Z]+ )?PRIVATE KEY-----)'

# Domain admin account names - FILL THESE IN MANUALLY.
# Grab them with:  (Get-ADGroupMember "Domain Admins" -Recursive).SamAccountName
$domainAdmins = '(?i)\b(admin1|admin2|admin3|admin4)\b'

# Files flagged just by their NAME/EXTENSION (logged to *.files.log), even if we
# never read them: keys, vaults, VM disks, dumps, backups, config, source...
$includeFilePattern = '(?i)(\.(vhdx?|vmdk|vdi|ova|config|cfg|conf|ini|git|kdbx?|kdb|psafe3|db|sqlite3?|mdf|ldf|bak|dump|py|ps1|psm1|bat|cmd|vbs|sh|env|properties|ya?ml|toml|ts|json|xml|key|pem|pfx|p12|jks|keystore|asc|ppk|rsa|der|kirbi|keytab|ccache|ovpn|rdp|rdg|rdm|vnc|mobaconf|tfstate|tfvars|pst|ost|mbox|pcap|pcapng|reg|old|orig|save|backup)$|^(id_(rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts|unattend\.xml|autounattend\.xml|sysprep\.(xml|inf)|web\.config|app\.config|appsettings(\.\w+)?\.json|\.env(\..+)?|\.netrc|_netrc|\.pgpass|\.git-credentials|\.htpasswd|\.npmrc|\.s3cfg|credentials(\.xml)?|confcons\.xml|wp-config\.php|secrets?\.(ya?ml|json|txt|xml)|(groups|services|scheduledtasks|datasources|drives)\.xml|ntds\.dit|sam|system|shadow)$)'

# Never scan the contents of these (binaries, media, logs...).
$excludeFilePattern = '(?i)\.(dll|exe|gdl|htm|html|xcf|qvd|xcp|msi|gitkeep|log|css|iso|adml|png|jpe?g|gif|bmp|ico|tiff?|webp|heic|woff2?|ttf|otf|eot|mp[34]|avi|mov|mkv|wmv|wav|flac|sys|cab|msp|mui|pdb|lib|obj)$'

# Don't -Raw read anything bigger than this (name rules above still catch big files).
$maxBytes = 50MB
#=============================================================================

#ascii banner (now with a little gradient, a raccoon quip, and a reveal)
function Get-tpBanner {
    $art = @'
                                                                      ^...^
 ______  ____    ____  _____ __ __  ____   ____  ____   ___     ____ <_* *_>
|      ||    \  /    |/ ___/|  |  ||    \ /    ||    \ |   \   /    | ¨\_/¨==^==
|      ||  D  )|  o  (   \_ |  |  ||  o  )  o  ||  _  ||    \ |  o  |==^== |[[[|
|_|  |_||    / |     |\__  ||  _  ||   _/|     ||  |  ||  D  ||     ||[[[| |[[[|
  |  |  |    \ |  _  |/  \ ||  |  ||  |  |  _  ||  |  ||     ||  _  ||[[[| |[[[|
  |__|  |__|\_||__|__| \___||__|__||__|  |__|__||__|__||_____||__|__|'---' '---'
'@ -split "`r?`n"
    $grad = 'DarkGreen','Green','Green','Cyan','Cyan','DarkCyan'
    for ($i = 0; $i -lt $art.Count; $i++) {
        Write-Host $art[$i] -ForegroundColor $grad[[Math]::Min($i, $grad.Count - 1)]
        Start-Sleep -Milliseconds 40
    }
    $quips = 'Lids off, gloves on.','Smells like plaintext in here...',
             'One admin''s trash is another admin''s Domain Admin.',
             'Somebody saved losenord.xlsx again, didn''t they?','Rummaging responsibly since 2024.'
    Write-Host "                                               Happy Dumpster Diving! " -ForegroundColor Cyan -NoNewline
    Write-Host "@str0k1rch" -ForegroundColor Magenta
    Write-Host "                                               NG  ~ $($quips | Get-Random) ~" -ForegroundColor Yellow
}

# No share list? Show help and bail.
if (-not $shareListFile) {
    Get-tpBanner
    Write-Host ""
    Write-Host "No sharelist found" -ForegroundColor Red
    Write-Host 'Example: .\trashPanda.ps1 "C:\Path\To\Your\ShareList.txt"' -ForegroundColor Green
    Write-Host 'list example (blank lines and #comments are ignored):' -ForegroundColor Yellow
    Write-Host '\\dc.contoso.net\share' -ForegroundColor Yellow
    Write-Host '\\files.contoso.net\share1$' -ForegroundColor Yellow
    Write-Host 'C:\' -ForegroundColor Yellow
    Write-Host 'D:\' -ForegroundColor Yellow
    Write-Host 'etc.. etc..'
    Exit
}
if (-not (Test-Path -LiteralPath $shareListFile)) {
    Write-Host "Share list not found: $shareListFile" -ForegroundColor Red
    Exit
}

# Prompt for the login used against the shares (a feature - stays manual).
$credentials = Get-Credential -Message 'trashPanda: login for the shares'
if (-not $credentials) { Write-Host "No credentials given. Bye!" -ForegroundColor Red; Exit }

# Read the share list (skip blanks and #comments).
$networkShares = Get-Content -LiteralPath $shareListFile |
    ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') }

$contentLog = "$shareListFile.log"
$filesLog   = "$shareListFile.files.log"

Get-tpBanner
Write-Host ""
Write-Host "Searching Admins : $domainAdmins" -ForegroundColor Red
Write-Host "regEx including  : $searchStringPattern" -ForegroundColor Blue
Write-Host "Logging by name  : $includeFilePattern" -ForegroundColor Green
Write-Host "Logging to       : $contentLog  and  $filesLog" -ForegroundColor Blue
Write-Host "To modify the strings, just edit the script" -ForegroundColor Green
Write-Host "__________________________________________________________________________"
Write-Host ""

# Pull context out around a match. Uses the real match index (fixed from v1).
function Get-ContextAroundMatch {
    param ([string]$content, [int]$index, [int]$length, [int]$pad = 40)
    $start = [Math]::Max(0, $index - $pad)
    $len   = [Math]::Min($content.Length - $start, $length + 2 * $pad)
    ($content.Substring($start, $len) -replace '[\r\n\t]+', ' ').Trim()
}

# Running tally for the dumpster report.
$script:nFiles = 0; $script:nContent = 0; $script:nDA = 0

# Dig through each share.
foreach ($share in $networkShares) {
    try {
        Write-Host "Now trying to dig through: $share" -ForegroundColor Red
        $isUnc = $share -like '\\*'

        # UNC paths get mounted with the creds; local drives (C:\) are read directly.
        if ($isUnc) {
            Get-PSDrive -Name TempDrive -ErrorAction SilentlyContinue | Remove-PSDrive -Force
            $null = New-PSDrive -Name TempDrive -PSProvider FileSystem -Root $share -Credential $credentials -ErrorAction Stop
            $root = 'TempDrive:\'
        } else {
            $root = $share
        }

        if (-not (Test-Path -LiteralPath $root)) {
            Write-Host "Unable to access $share" -ForegroundColor Yellow
            continue
        }

        # -Force picks up hidden/system files (.env, .git, ...). -File skips folders.
        Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
            $file = $_

            # 1) flag by NAME / EXTENSION (green = look into this file)
            if ($file.Name -match $includeFilePattern) {
                Write-Host "  [file] $($file.FullName)  <# Look into this file!" -ForegroundColor Green
                Add-Content -LiteralPath $filesLog -Value "$($file.FullName) <###" -Encoding UTF8
                $script:nFiles++
            }

            # 2) scan CONTENT (skip excluded, empty, and oversized files)
            if ($file.Extension -match $excludeFilePattern) { return }
            if ($file.Length -eq 0 -or $file.Length -gt $maxBytes) { return }

            # -LiteralPath so names with [ ] don't get treated as wildcards (fixed from v1)
            $content = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $content) { return }

            # keyword hit (yellow path, blue context)
            $hit = [regex]::Match($content, $searchStringPattern)
            if ($hit.Success) {
                $context = Get-ContextAroundMatch $content $hit.Index $hit.Length
                Write-Host "  $($file.FullName)" -ForegroundColor Yellow
                Write-Host "    $context" -ForegroundColor Blue
                Add-Content -LiteralPath $contentLog -Encoding UTF8 -Value @(
                    $file.FullName, "--------File content-----------", $context, "-------------------")
                $script:nContent++
            }

            # domain admin reference (red!)
            $da = [regex]::Match($content, $domainAdmins)
            if ($da.Success) {
                $context = Get-ContextAroundMatch $content $da.Index $da.Length
                Write-Host "  $($file.FullName)" -ForegroundColor Yellow
                Write-Host "    Domain Admin reference found!" -ForegroundColor Red
                Write-Host "    $context" -ForegroundColor Blue
                Add-Content -LiteralPath $contentLog -Encoding UTF8 -Value @(
                    $file.FullName, "--------File content-----------", "DA reference found!", $context, "-------------------")
                $script:nDA++
            }
        }
    }
    catch {
        Write-Host "Error accessing $($share): $_" -ForegroundColor Red
    }
    finally {
        if ($isUnc) { Remove-PSDrive -Name TempDrive -ErrorAction SilentlyContinue }
    }
}

# ---- the dumpster report ----
Write-Host ""
Write-Host "__________________________________________________________________________"
Write-Host "   ^...^    " -ForegroundColor Green -NoNewline; Write-Host "D U M P S T E R   R E P O R T" -ForegroundColor Cyan
Write-Host "  <_* *_>   " -ForegroundColor Green -NoNewline; Write-Host "Files flagged by name : $script:nFiles" -ForegroundColor Green
Write-Host "  ¨\_/¨     " -ForegroundColor Green -NoNewline; Write-Host "Content keyword hits  : $script:nContent" -ForegroundColor Yellow
Write-Host "   |[[[|    " -ForegroundColor Green -NoNewline; Write-Host "Domain Admin hits     : $script:nDA" -ForegroundColor Red
Write-Host "   |[[[|    " -ForegroundColor Green -NoNewline; Write-Host "Logs: $contentLog" -ForegroundColor Blue
Write-Host "   '---'    " -ForegroundColor Green -NoNewline; Write-Host "      $filesLog" -ForegroundColor Blue
Write-Host ""
Write-Host "Happy Diving! @str0k1rch" -ForegroundColor Cyan
