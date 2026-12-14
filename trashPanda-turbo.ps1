#requires -Version 5.1
<#
.SYNOPSIS
    trashPanda 2.0 TURBO - dig through file shares for sensitive files (blue team / authorized audits).

.DESCRIPTION
    Prompts for your login, connects to every share in the list, and hunts for:
      * sensitive file NAMES / extensions  (keys, vaults, VM disks, backups, unattend.xml ...)
      * sensitive CONTENT in text files    (passwords, private keys, cloud keys, GPP cpassword ...)
      * sensitive content inside Office    (docx/xlsx/pptx/odt are unzipped and their XML scanned)
      * interesting FOLDERS                (.git, .ssh, .aws ...)
    Findings get the NTFS ACL checked and are flagged if readable by broad groups
    (Everyone, Authenticated Users, BUILTIN\Users, Domain Users/Computers/Guests).
    NOTE: share-level permissions are NOT evaluated, only NTFS.

    Built for speed:
      * runspace pool (works on 5.1 and 7) - every top-level folder of every share is its own work item,
        so one huge share is split across threads too
      * regexes compiled ONCE and shared by all threads; one combined pre-filter regex per file,
        individual rules only run when the pre-filter hits
      * binary/compressed extensions are never opened; each text file is opened once, binary check on the first 8 KB
      * ACL lookups only for Medium+ findings, once per file, SID->name translations cached
      * CSV/error log written through open stream writers (no per-row Export-Csv)
      * console only shows Medium+ live (-ShowLevel), everything is in the CSV

    Everything is manual: patterns, extensions and the domain admin list live in
    Get-tpDefaultConfig below, or in a JSON file you pass with -ConfigFile.

    This is the heavy sibling of the simple trashPanda.ps1 - same soul, bigger engine.

.EXAMPLE
    .\trashPanda-turbo.ps1 .\shares.txt
.EXAMPLE
    .\trashPanda-turbo.ps1 .\shares.txt -ThrottleLimit 16 -ShowLevel High
.EXAMPLE
    .\trashPanda-turbo.ps1 .\shares.txt -NamesOnly        # fastest triage pass, no file contents read
.EXAMPLE
    .\trashPanda-turbo.ps1 -ExportConfig .\tp.json        # dump defaults, edit, then:
    .\trashPanda-turbo.ps1 .\shares.txt -ConfigFile .\tp.json

.NOTES
    trashPanda version 2.0 by str0k1rch   (v1.0 2024-03-31)
    PowerShell 7 recommended (faster, long paths > 260 chars). 5.1 works.
    Keep this file saved as UTF-8 *with BOM* so Windows PowerShell 5.1 reads ¨ and ö correctly.
#>
[CmdletBinding()]
param (
    [Parameter(Position = 0)]
    [string]$ShareListFile,

    # JSON config overriding any of the defaults (see -ExportConfig).
    [string]$ConfigFile,

    # Write the default config to this JSON file and exit.
    [string]$ExportConfig,

    # Output file prefix. Default: next to the share list file.
    [string]$OutputPrefix,

    # Max file size (MB) whose CONTENT is scanned. Name rules apply to all sizes.
    [ValidateRange(1, 2000)]
    [int]$MaxScanMB = 5,

    # Worker threads. SMB is latency-bound, so going above your core count is fine.
    [ValidateRange(1, 128)]
    [int]$ThrottleLimit = 12,

    # Max folder depth (protects against reparse-point loops).
    [int]$MaxDepth = 40,

    # Lowest severity printed live to the console (everything always goes to CSV).
    [ValidateSet('Critical', 'High', 'Medium', 'Review')]
    [string]$ShowLevel = 'Medium',

    # Name/extension/folder rules only - never opens files. Fastest.
    [switch]$NamesOnly,

    # Skip unzipping Office documents.
    [switch]$NoOffice,

    # CSV delimiter. Defaults to your culture's list separator (';' on Swedish Windows, so Excel opens it right).
    [string]$Delimiter = (Get-Culture).TextInfo.ListSeparator,

    [switch]$NoBanner
)

#region ------------------------------------------------------------ banner
function Show-tpBanner {
    param([switch]$Fast)

    $art = @'
                                                                      ^...^
 ______  ____    ____  _____ __ __  ____   ____  ____   ___     ____ <_* *_>
|      ||    \  /    |/ ___/|  |  ||    \ /    ||    \ |   \   /    | ¨\_/¨==^==
|      ||  D  )|  o  (   \_ |  |  ||  o  )  o  ||  _  ||    \ |  o  |==^== |[[[|
|_|  |_||    / |     |\__  ||  _  ||   _/|     ||  |  ||  D  ||     ||[[[| |[[[|
  |  |  |    \ |  _  |/  \ ||  |  ||  |  |  _  ||  |  ||     ||  _  ||[[[| |[[[|
  |__|  |__|\_||__|__| \___||__|__||__|  |__|__||__|__||_____||__|__|'---' '---'
'@ -split "`r?`n"

    $gradient = 'DarkGreen', 'Green', 'Green', 'Cyan', 'Cyan', 'DarkCyan', 'Magenta'
    $quips = @(
        "One admin's trash is another admin's Domain Admin."
        'Lids off, gloves on.'
        'Smells like plaintext in here...'
        'If it is on the share, it is in scope.'
        'Rummaging responsibly since 2024.'
        'Somebody saved lösenord.xlsx again, didn''t they?'
        'Night shift at the dumpster. Bring snacks.'
    )

    Write-Host ''
    for ($i = 0; $i -lt $art.Count; $i++) {
        Write-Host $art[$i] -ForegroundColor $gradient[[Math]::Min($i, $gradient.Count - 1)]
        if (-not $Fast) { Start-Sleep -Milliseconds 45 }
    }
    Write-Host '                                               Happy Dumpster Diving! ' -ForegroundColor Cyan -NoNewline
    Write-Host '@str0k1rch' -ForegroundColor Magenta
    Write-Host '                                               v2.0 TURBO ' -ForegroundColor DarkGray -NoNewline
    Write-Host "~ $($quips | Get-Random) ~" -ForegroundColor Yellow
    Write-Host ''
}

function Show-tpHelp {
    Write-Host 'No sharelist found' -ForegroundColor Red
    Write-Host 'Example: .\trashPanda-turbo.ps1 "C:\Path\To\Your\ShareList.txt"' -ForegroundColor Green
    Write-Host '         .\trashPanda-turbo.ps1 .\shares.txt -ThrottleLimit 16        (more threads)' -ForegroundColor Green
    Write-Host '         .\trashPanda-turbo.ps1 .\shares.txt -NamesOnly               (fast triage, no file opens)' -ForegroundColor Green
    Write-Host '         .\trashPanda-turbo.ps1 -ExportConfig .\tp.json               (dump rules to edit)' -ForegroundColor Green
    Write-Host '         .\trashPanda-turbo.ps1 .\shares.txt -ConfigFile .\tp.json' -ForegroundColor Green
    Write-Host 'list example (blank lines and #comments are ignored):' -ForegroundColor Yellow
    Write-Host '\\dc.contoso.net\share' -ForegroundColor Yellow
    Write-Host '\\files.contoso.net\share1$' -ForegroundColor Yellow
    Write-Host '\\files.contoso.net\share2$\some\subfolder' -ForegroundColor Yellow
    Write-Host 'C:\' -ForegroundColor Yellow
    Write-Host 'D:\' -ForegroundColor Yellow
    Write-Host 'etc.. etc..'
}
#endregion

#region ------------------------------------------------------------ config (edit me!)
function Get-tpDefaultConfig {
    # Severity: Critical > High > Medium > Review
    # Patterns are .NET regex, matched case-INSENSITIVE. \u00f6 = ö, \u00e4 = ä (keeps the file encoding-proof).
    [ordered]@{

        # ---- Domain admin account names - fill in MANUALLY (sAMAccountNames, no domain prefix)
        DomainAdmins = @('admin1', 'admin2', 'admin3', 'admin4')

        # ---- Content rules: first hit per rule per file is reported
        ContentRules = @(
            [ordered]@{ Name = 'PrivateKey';          Severity = 'Critical'; Pattern = '-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----' }
            [ordered]@{ Name = 'GPP-cpassword';       Severity = 'Critical'; Pattern = 'cpassword\s*=\s*"[^"]{8,}' }
            [ordered]@{ Name = 'AWSAccessKey';        Severity = 'Critical'; Pattern = '\b(?:AKIA|ASIA)[0-9A-Z]{16}\b' }
            [ordered]@{ Name = 'AzureStorageKey';     Severity = 'Critical'; Pattern = 'AccountKey\s*=\s*[A-Za-z0-9+/]{40,}={0,2}' }
            [ordered]@{ Name = 'GitHubToken';         Severity = 'Critical'; Pattern = '\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}' }
            [ordered]@{ Name = 'SlackToken';          Severity = 'High';     Pattern = '\bxox[abposr]-[A-Za-z0-9-]{10,}' }
            [ordered]@{ Name = 'SqlSa';               Severity = 'High';     Pattern = '\bsql ?-?sa\b|\b(?:user id|uid)\s*=\s*sa\b' }
            [ordered]@{ Name = 'PasswordAssignment';  Severity = 'High';     Pattern = '\b(?:password|passwd|pwd|pass|l[o\u00f6]senord|l[o\u00f6]sen|passord)\s*[:=]\s*["'']?[^\s"''<>;]{3,}' }
            [ordered]@{ Name = 'ConnectionString';    Severity = 'High';     Pattern = 'connectionstrings?\s*=|(?:server|data source)\s*=[^;]+;[^\n]*(?:password|pwd)\s*=' }
            [ordered]@{ Name = 'PlainTextSecureStr';  Severity = 'High';     Pattern = 'ConvertTo-SecureString\s+[^\n]*-AsPlainText' }
            [ordered]@{ Name = 'NetUseCreds';         Severity = 'High';     Pattern = 'net\s+use\s+[^\n]*/u(?:ser)?:\S+\s+\S+' }
            [ordered]@{ Name = 'XmlPassword';         Severity = 'High';     Pattern = '<(?:password|adminpassword|administratorpassword)>\s*(?:<value>)?\s*[^<\s]{3,}' }
            [ordered]@{ Name = 'mRemoteNG';           Severity = 'High';     Pattern = 'mRemote(?:NG)?\b' }
            [ordered]@{ Name = 'AdminCredential';     Severity = 'Medium';   Pattern = 'admin\w{0,20}\W{0,3}(?:pass|pwd|l[o\u00f6]sen)' }
            [ordered]@{ Name = 'SecretAssignment';    Severity = 'Medium';   Pattern = '\b(?:client_?secret|api_?key|apikey|secret|token|key)\s*[:=]\s*["'']?[^\s"''<>;]{6,}' }
            [ordered]@{ Name = 'JWT';                 Severity = 'Medium';   Pattern = '\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}' }
            [ordered]@{ Name = 'PasswordKeyword';     Severity = 'Review';   Pattern = 'password|passwd|l[o\u00f6]senord|\bl[o\u00f6]sen\b|passord|\bsecret\b' }
            [ordered]@{ Name = 'UsernameAssignment';  Severity = 'Review';   Pattern = '\b(?:username|user_?name|anv[a\u00e4]ndarnamn)\s*[:=]' }
            # org-specific keywords from v1 - swap for your own
            [ordered]@{ Name = 'OrgKeywords';         Severity = 'Review';   Pattern = 'dokumentation|decapus' }
        )

        # ---- File NAME rules (matched against the file name incl. extension). Highest severity wins per file.
        NameRules = @(
            [ordered]@{ Name = 'NTDS/Hive';           Severity = 'Critical'; Pattern = '^ntds\.dit$|^(?:sam|system|security)(?:\.(?:bak|old|save|hiv|sav))?$' }
            [ordered]@{ Name = 'LsassDump';           Severity = 'Critical'; Pattern = 'lsass.*\.(?:dmp|bin|zip)$' }
            [ordered]@{ Name = 'SSHPrivateKey';       Severity = 'Critical'; Pattern = '^id_(?:rsa|dsa|ecdsa|ed25519)$' }
            [ordered]@{ Name = 'KerberosMaterial';    Severity = 'Critical'; Pattern = '\.(?:kirbi|ccache|keytab)$' }
            [ordered]@{ Name = 'KeyMaterial';         Severity = 'High';     Pattern = '\.(?:pem|key|ppk|pfx|p12|jks|keystore|asc|gpg|pgp|der|p7b|cer)$' }
            [ordered]@{ Name = 'PasswordVault';       Severity = 'High';     Pattern = '\.(?:kdbx?|kdb|psafe3|1pif|agilekeychain|opvault|bwdb|spi)$' }
            [ordered]@{ Name = 'Unattend';            Severity = 'High';     Pattern = '^(?:auto)?unattend(?:ed)?\.(?:xml|txt|inf)$|^sysprep\.(?:xml|inf)$' }
            [ordered]@{ Name = 'SecretsFile';         Severity = 'High';     Pattern = '^(?:\.env(?:\..+)?|\.netrc|_netrc|\.pgpass|\.git-credentials|\.htpasswd|\.npmrc|\.pypirc|\.s3cfg|\.dockercfg|credentials(?:\.xml)?|confcons\.xml|wp-config\.php|secrets?\.(?:ya?ml|json|txt|xml)|shadow|vault\.(?:ya?ml|json))$' }
            [ordered]@{ Name = 'BrowserCredStore';    Severity = 'High';     Pattern = '^(?:login data|key3\.db|key4\.db|logins\.json|cert9\.db)$' }
            [ordered]@{ Name = 'Terraform';           Severity = 'High';     Pattern = '\.(?:tfstate|tfvars)(?:\.backup)?$' }
            [ordered]@{ Name = 'VMDisk/MemDump';      Severity = 'High';     Pattern = '\.(?:vhdx?|vmdk|vdi|ova|ovf|qcow2|vmsn|vmem|vmss|avhdx?|dmp|hdmp|mdmp)$' }
            [ordered]@{ Name = 'BackupImage';         Severity = 'High';     Pattern = '\.(?:vbk|vib|vrb|vbm|tib|tibx|gho|v2i|bkf|wim)$' }
            [ordered]@{ Name = 'NameKeyword';         Severity = 'Medium';   Pattern = 'l[o\u00f6]senord|passw|credential|\bcreds?\b|inlogg|kontouppgift|hemlig|nyckel|secret' }
            [ordered]@{ Name = 'RemoteAccessConfig';  Severity = 'Medium';   Pattern = '\.(?:rdp|rdg|rdm|rdcman|rtsz|vnc|ovpn|remmina|tscx|sdtid|mobaconf|ica|pcf|rdgx|xshell|ppkx)$' }
            [ordered]@{ Name = 'GPPXml';              Severity = 'Medium';   Pattern = '^(?:groups|services|scheduledtasks|datasources|drives|printers)\.xml$' }
            [ordered]@{ Name = 'Database/Dump';       Severity = 'Medium';   Pattern = '\.(?:sql|dump|mdf|ldf|ndf|bak|sqlite3?|db|accdb|mdb|bacpac|dacpac|sdf|dbf)$' }
            [ordered]@{ Name = 'Mailbox';             Severity = 'Medium';   Pattern = '\.(?:pst|ost|mbox|eml|msg)$' }
            [ordered]@{ Name = 'NetworkCapture';      Severity = 'Medium';   Pattern = '\.(?:pcap|pcapng|cap|etl|har|saz)$' }
            [ordered]@{ Name = 'WebConfig';           Severity = 'Medium';   Pattern = '^(?:web|app|appsettings(?:\.\w+)?)\.(?:config|json)$' }
            [ordered]@{ Name = 'OldCopy';             Severity = 'Review';   Pattern = '\.(?:old|orig|backup|bkp|save|swp|tmp~)$|~$' }
            [ordered]@{ Name = 'Script/Config';       Severity = 'Review';   Pattern = '\.(?:config|cfg|conf|ini|inf|reg|properties|ya?ml|toml|py|ts|ps1|psm1|bat|cmd|vbs|vbe|wsf|sh|git)$' }
        )

        # ---- Folder NAME rules
        DirRules = @(
            [ordered]@{ Name = 'SSHFolder';           Severity = 'High';     Pattern = '^\.ssh$' }
            [ordered]@{ Name = 'CloudCliFolder';      Severity = 'High';     Pattern = '^\.(?:aws|azure|kube|gcloud|docker|terraform\.d)$' }
            [ordered]@{ Name = 'GitRepo';             Severity = 'Medium';   Pattern = '^\.git$' }
            [ordered]@{ Name = 'GnuPG';               Severity = 'Medium';   Pattern = '^\.gnupg$' }
            [ordered]@{ Name = 'FolderKeyword';       Severity = 'Medium';   Pattern = 'l[o\u00f6]senord|password|credential|hemlig|secret' }
        )

        # ---- Skipped entirely (extension, with dot)
        ExcludeExtensions = @(
            '.dll', '.exe', '.gdl', '.htm', '.xcf', '.qvd', '.xcp', '.msi', '.gitkeep', '.log', '.css', '.iso', '.adml',
            '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.tif', '.tiff', '.heic', '.webp',
            '.mp3', '.mp4', '.avi', '.mov', '.mkv', '.wav', '.wmv', '.flac',
            '.ttf', '.otf', '.woff', '.woff2', '.eot', '.sys', '.cab', '.msp', '.mui', '.pdb', '.lib', '.obj'
        )

        # ---- Folders never entered (exact name)
        ExcludeDirs = @('WinSxS', 'System Volume Information', 'node_modules', 'assembly')

        # ---- Never opened for content (binary/compressed - opening them over SMB is pure waste). Name rules still apply.
        BinaryExtensions = @(
            '.pdf', '.zip', '.7z', '.rar', '.gz', '.tgz', '.tar', '.bz2', '.xz', '.cab', '.jar', '.war', '.ear', '.class',
            '.doc', '.xls', '.ppt', '.mpp', '.vsd', '.vsdx', '.one', '.pub', '.psd', '.ai', '.dwg', '.dxf', '.indd',
            '.mdb', '.accdb', '.mdf', '.ldf', '.ndf', '.pst', '.ost', '.msg', '.sqlite', '.sqlite3', '.db', '.dbf',
            '.vhd', '.vhdx', '.avhd', '.avhdx', '.vmdk', '.vdi', '.ova', '.qcow2', '.vmem', '.vmsn', '.vmss', '.dmp', '.hdmp', '.mdmp',
            '.vbk', '.vib', '.vrb', '.tib', '.tibx', '.gho', '.wim', '.bkf', '.kdbx', '.kdb', '.psafe3', '.pfx', '.p12', '.jks',
            '.der', '.kirbi', '.ccache', '.keytab', '.pcap', '.pcapng', '.etl', '.bin', '.img', '.pyc', '.o', '.so'
        )

        # ---- ACL lookup (a network round trip) only for findings at or above this severity
        AclMinSeverity = 'Medium'

        # ---- Zip-based Office formats whose XML is extracted and scanned
        OfficeExtensions = @('.docx', '.docm', '.dotx', '.xlsx', '.xlsm', '.xltx', '.pptx', '.pptm', '.odt', '.ods', '.odp')
    }
}
#endregion

#region ------------------------------------------------------------ scanner (one work item, runs inside the runspace pool)
$ScanUnit = {
    param($Unit, $C, $Queue)
    # $Unit : Path, Share, Recurse, Depth
    # $C    : shared, read-only context (compiled regexes, sets, caches) built once in main
    # $Queue: ConcurrentQueue that main drains

    $stats = @{ Files = 0; Scanned = 0; Findings = 0 }

    function Send($obj) { $Queue.Enqueue($obj) }
    function Send-Err([string]$path, [string]$msg) {
        Send ([pscustomobject]@{ Kind = 'Error'; Share = $Unit.Share; Path = $path; Message = $msg })
    }

    function Resolve-Sid([string]$sid) {
        $n = $null
        if ($C.SidCache.TryGetValue($sid, [ref]$n)) { return $n }
        try { $n = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value } catch { $n = $sid }
        [void]$C.SidCache.TryAdd($sid, $n)
        $n
    }

    function Get-Exposure($item) {
        $res = @{ Exposed = $false; OpenTo = ''; Owner = '' }
        try {
            if ($C.NetFx) { $sec = $item.GetAccessControl() }
            else          { $sec = [IO.FileSystemAclExtensions]::GetAccessControl($item) }
            $sidType = [Security.Principal.SecurityIdentifier]
            try { $res.Owner = Resolve-Sid $sec.GetOwner($sidType).Value } catch { }
            $who = foreach ($rule in $sec.GetAccessRules($true, $true, $sidType)) {
                if ($rule.AccessControlType -ne 'Allow') { continue }
                $sid = $rule.IdentityReference.Value
                if (-not ($C.BroadSids.Contains($sid) -or $sid -match '^S-1-5-21-[\d-]+-(?:513|514|515)$')) { continue }
                $v = [int]$rule.FileSystemRights
                # ReadData (0x1), GenericAll (0x10000000), GenericRead (0x80000000 = sign bit)
                if (-not (($v -band 0x1) -or ($v -band 0x10000000) -or ($v -lt 0))) { continue }
                Resolve-Sid $sid
            }
            $res.OpenTo = (@($who) | Select-Object -Unique) -join '; '
            $res.Exposed = [bool]$res.OpenTo
        } catch {
            $res.OpenTo = 'ACL unreadable'
        }
        $res
    }

    function Send-Hits($item, $hits, [long]$size) {
        $top = 0
        foreach ($h in $hits) { if ($C.SevRank[$h.Severity] -gt $top) { $top = $C.SevRank[$h.Severity] } }
        if ($top -ge $C.AclMin) { $exp = Get-Exposure $item } else { $exp = @{ Exposed = $false; OpenTo = '-'; Owner = '-' } }
        $lwt = $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
        foreach ($h in $hits) {
            $stats.Findings++
            Send ([pscustomobject]@{
                Kind = 'Finding'; Severity = $h.Severity; Rule = $h.Rule; MatchType = $h.MatchType
                Exposed = $exp.Exposed; OpenTo = $exp.OpenTo; Path = $item.FullName; Context = $h.Context
                SizeKB = [Math]::Round($size / 1KB, 1); LastWriteTime = $lwt; Owner = $exp.Owner; Share = $Unit.Share
            })
        }
    }

    function Read-Fill($fs, [byte[]]$buf, [int]$offset, [int]$count) {
        $total = 0
        while ($total -lt $count) {
            $n = $fs.Read($buf, $offset + $total, $count - $total)
            if ($n -le 0) { break }
            $total += $n
        }
        $total
    }

    function Open-Shared([string]$path) {
        [IO.FileStream]::new($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete', 65536, [IO.FileOptions]::SequentialScan)
    }

    # One open per file: read first 8 KB, bail if binary, otherwise read the rest into the same buffer.
    function Read-TextFile([IO.FileInfo]$f) {
        $len = [int][Math]::Min($f.Length, [long]$C.MaxScanBytes)
        $buf = New-Object byte[] $len
        $fs = Open-Shared $f.FullName
        try {
            $total = Read-Fill $fs $buf 0 ([Math]::Min($len, 8192))
            $bom = ($total -ge 2 -and (($buf[0] -eq 0xFF -and $buf[1] -eq 0xFE) -or ($buf[0] -eq 0xFE -and $buf[1] -eq 0xFF))) -or
                   ($total -ge 3 -and $buf[0] -eq 0xEF -and $buf[1] -eq 0xBB -and $buf[2] -eq 0xBF)
            # null byte without BOM = binary (UTF-16 files WITH BOM, like many unattend.xml, are still read)
            if (-not $bom -and [Array]::IndexOf($buf, [byte]0, 0, $total) -ge 0) { return $null }
            if ($total -lt $len) { $total += Read-Fill $fs $buf $total ($len - $total) }
        } finally { $fs.Dispose() }

        if ($bom) {
            $sr = [IO.StreamReader]::new([IO.MemoryStream]::new($buf, 0, $total), $true)
            try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
        }
        # strict UTF-8 first, fall back to Windows-1252 so 'lösenord' in old ANSI files still matches
        try { return $C.Utf8.GetString($buf, 0, $total) } catch { return $C.Ansi.GetString($buf, 0, $total) }
    }

    # Returns extracted text, or $true if it is an encrypted (OLE-wrapped) OOXML file.
    function Read-OfficeText([IO.FileInfo]$f) {
        $fs = Open-Shared $f.FullName
        try {
            $sig = New-Object byte[] 4
            if ((Read-Fill $fs $sig 0 4) -eq 4 -and $sig[0] -eq 0xD0 -and $sig[1] -eq 0xCF -and $sig[2] -eq 0x11 -and $sig[3] -eq 0xE0) { return $true }
            [void]$fs.Seek(0, [IO.SeekOrigin]::Begin)
            $sb = [Text.StringBuilder]::new()
            $zip = [IO.Compression.ZipArchive]::new($fs, [IO.Compression.ZipArchiveMode]::Read, $true)
            try {
                foreach ($e in $zip.Entries) {
                    if (-not $C.OfficeEntry.IsMatch($e.FullName) -or $e.Length -gt $C.MaxScanBytes) { continue }
                    $r = [IO.StreamReader]::new($e.Open())
                    try { $xml = $r.ReadToEnd() } finally { $r.Dispose() }
                    # paragraph/cell ends become spaces; other tags vanish so split runs ("lösen"+"ord") rejoin
                    $xml = $C.OfficeBreak.Replace($xml, ' ')
                    $xml = $C.XmlTag.Replace($xml, '')
                    [void]$sb.Append([Net.WebUtility]::HtmlDecode($xml)).Append(' ')
                    if ($sb.Length -gt $C.MaxScanBytes) { break }
                }
            } finally { $zip.Dispose() }
            return $sb.ToString()
        } finally { $fs.Dispose() }
    }

    function Get-Context([string]$text, $m) {
        $s = [Math]::Max(0, $m.Index - 40)
        $len = [Math]::Min($text.Length - $s, $m.Length + 80)
        $C.CtxClean.Replace($text.Substring($s, $len), ' | ').Trim()
    }

    function Test-File([IO.FileInfo]$f) {
        $stats.Files++
        try {
            $ext = $f.Extension
            if ($ext -and $C.Exclude.Contains($ext)) { return }
            $hits = [Collections.Generic.List[object]]::new()

            # ---- name rules (pre-filter, then most severe single rule)
            if ($C.NameAny.IsMatch($f.Name)) {
                $best = $null
                foreach ($nr in $C.NameRx) {
                    if ((-not $best -or $C.SevRank[$nr.Severity] -gt $C.SevRank[$best.Severity]) -and $nr.Rx.IsMatch($f.Name)) { $best = $nr }
                }
                if ($best) { $hits.Add(@{ Rule = $best.Name; Severity = $best.Severity; MatchType = 'Name'; Context = '' }) }
            }

            # ---- content rules
            if (-not $C.NamesOnly -and $f.Length -gt 0 -and $f.Length -le $C.MaxScanBytes -and -not ($ext -and $C.Binary.Contains($ext))) {
                $text = $null; $mt = 'Content'
                if ($ext -and $C.Office.Contains($ext)) {
                    if (-not $C.NoOffice) {
                        $text = Read-OfficeText $f; $mt = 'Office'
                        if ($text -is [bool]) {
                            $hits.Add(@{ Rule = 'EncryptedOfficeDoc'; Severity = 'Medium'; MatchType = 'Name'; Context = 'Password protected Office document' })
                            $text = $null
                        }
                    }
                } else {
                    $text = Read-TextFile $f
                }
                if ($text) {
                    $stats.Scanned++
                    $any = $true
                    try { $any = $C.ContentAny.IsMatch($text) } catch { }   # timeout -> fall through to the individual rules
                    if ($any) {
                        foreach ($cr in $C.ContentRx) {
                            try { $m = $cr.Rx.Match($text) }
                            catch { Send-Err $f.FullName "Regex timeout on rule $($cr.Name)"; continue }
                            if ($m.Success) { $hits.Add(@{ Rule = $cr.Name; Severity = $cr.Severity; MatchType = $mt; Context = (Get-Context $text $m) }) }
                        }
                    }
                }
            }

            if ($hits.Count) { Send-Hits $f $hits $f.Length }
        } catch {
            Send-Err $f.FullName $_.Exception.Message
        }
    }

    function Test-Dir([IO.DirectoryInfo]$d) {
        foreach ($dr in $C.DirRx) {
            if ($dr.Rx.IsMatch($d.Name)) {
                Send-Hits $d @(@{ Rule = $dr.Name; Severity = $dr.Severity; MatchType = 'Folder'; Context = '' }) 0
                return
            }
        }
    }

    # ---------------------------------------------------------------- walk
    $status = 'OK'
    try {
        $root = [IO.DirectoryInfo]::new($Unit.Path)
        if ($Unit.Depth -gt 0) { Test-Dir $root }
        $stack = [Collections.Generic.Stack[object]]::new()
        $stack.Push([Tuple]::Create($root, [int]$Unit.Depth))

        while ($stack.Count) {
            $node = $stack.Pop()
            $dir = $node.Item1
            $depth = $node.Item2

            if ($Unit.Recurse) {
                try {
                    foreach ($sd in $dir.EnumerateDirectories()) {
                        if ($C.ExcludeDirs.Contains($sd.Name)) { continue }
                        Test-Dir $sd
                        # reparse points (incl. DFS links) are followed; depth cap stops loops
                        if ($depth + 1 -le $C.MaxDepth) { $stack.Push([Tuple]::Create($sd, [int]($depth + 1))) }
                        else { Send-Err $sd.FullName "Max depth $($C.MaxDepth) reached - not descending" }
                    }
                } catch { Send-Err $dir.FullName "Dir listing failed: $($_.Exception.Message)" }
            }

            try { foreach ($f in $dir.EnumerateFiles()) { Test-File $f } }
            catch { Send-Err $dir.FullName "File listing failed: $($_.Exception.Message)" }
        }
    } catch {
        Send-Err $Unit.Path "Error: $($_.Exception.Message)"
        $status = 'Failed'
    } finally {
        Send ([pscustomobject]@{ Kind = 'Stats'; Share = $Unit.Share; Status = $status; Files = $stats.Files; Scanned = $stats.Scanned; Findings = $stats.Findings })
    }
}
#endregion

#region ------------------------------------------------------------ main
$cfg = Get-tpDefaultConfig

if ($ExportConfig) {
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $ExportConfig -Encoding UTF8
    Write-Host "Default config written to $ExportConfig - edit away, then run with -ConfigFile" -ForegroundColor Green
    return
}

if (-not $ShareListFile) {
    Show-tpBanner -Fast
    Show-tpHelp
    return
}
if (-not (Test-Path -LiteralPath $ShareListFile)) {
    Write-Host "Share list not found: $ShareListFile" -ForegroundColor Red
    return
}
if ($ConfigFile) {
    $userCfg = Get-Content -LiteralPath $ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($p in $userCfg.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
}

$shares = @(Get-Content -LiteralPath $ShareListFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
if (-not $shares.Count) { Write-Host 'Share list is empty.' -ForegroundColor Red; return }

if (-not $NoBanner) { Show-tpBanner }

# ---- the login prompt (a feature, not a bug)
$cred = Get-Credential -Message 'trashPanda: login for the shares'
if (-not $cred) { Write-Host 'No credentials given - nothing to dig with. Bye!' -ForegroundColor Red; return }

# Native SMB connect/disconnect (WNetAddConnection2) so plain .NET file APIs use your credentials
if (-not ('TrashPanda.NetConn' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace TrashPanda {
    public static class NetConn {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public class NETRESOURCE {
            public int dwScope = 0;
            public int dwType = 1;          // RESOURCETYPE_DISK
            public int dwDisplayType = 0;
            public int dwUsage = 0;
            public string lpLocalName = null;
            public string lpRemoteName;
            public string lpComment = null;
            public string lpProvider = null;
        }
        [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
        private static extern int WNetAddConnection2(NETRESOURCE netResource, string password, string username, int flags);
        [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
        private static extern int WNetCancelConnection2(string name, int flags, bool force);
        public static int Connect(string remote, string user, string password) {
            NETRESOURCE nr = new NETRESOURCE();
            nr.lpRemoteName = remote;
            return WNetAddConnection2(nr, password, user, 0);
        }
        public static int Disconnect(string remote) { return WNetCancelConnection2(remote, 0, true); }
    }
}
'@
}
Add-Type -AssemblyName System.IO.Compression

# ---- compile everything ONCE; regex objects are thread-safe and shared by all workers
$sevRank = @{ Critical = 4; High = 3; Medium = 2; Review = 1 }
$rxOpts  = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled'
function New-RuleSet($rules) {
    , @(foreach ($r in $rules) { [pscustomobject]@{ Name = $r.Name; Severity = $r.Severity; Rx = [regex]::new($r.Pattern, $rxOpts, [TimeSpan]::FromSeconds(3)) } })
}
function New-AnyRx($rules) {
    [regex]::new('(?:' + ((@($rules) | ForEach-Object { $_.Pattern }) -join ')|(?:') + ')', $rxOpts, [TimeSpan]::FromSeconds(5))
}
function New-Set($items) { [Collections.Generic.HashSet[string]]::new([string[]]@($items | Where-Object { $_ }), [StringComparer]::OrdinalIgnoreCase) }

$contentRules = [Collections.Generic.List[object]]::new()
foreach ($r in $cfg.ContentRules) { $contentRules.Add($r) }
$da = @($cfg.DomainAdmins | Where-Object { $_ })
if ($da.Count) {
    $contentRules.Add([pscustomobject]@{
        Name = 'DomainAdminReference'; Severity = 'High'
        Pattern = '(?<![\w.-])(?:' + (($da | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w-])'
    })
}
try { $ansi = [Text.Encoding]::GetEncoding(1252) } catch { $ansi = [Text.Encoding]::GetEncoding(28591) }

$C = @{
    ContentRx    = New-RuleSet $contentRules
    ContentAny   = New-AnyRx $contentRules
    NameRx       = New-RuleSet $cfg.NameRules
    NameAny      = New-AnyRx $cfg.NameRules
    DirRx        = New-RuleSet $cfg.DirRules
    Exclude      = New-Set $cfg.ExcludeExtensions
    ExcludeDirs  = New-Set $cfg.ExcludeDirs
    Binary       = New-Set $cfg.BinaryExtensions
    Office       = New-Set $cfg.OfficeExtensions
    BroadSids    = New-Set @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-7', 'S-1-5-32-546')
    SidCache     = [Collections.Concurrent.ConcurrentDictionary[string, string]]::new()
    SevRank      = $sevRank
    AclMin       = $sevRank[[string]$cfg.AclMinSeverity]
    MaxScanBytes = $MaxScanMB * 1MB
    MaxDepth     = $MaxDepth
    NamesOnly    = [bool]$NamesOnly
    NoOffice     = [bool]$NoOffice
    NetFx        = ($PSVersionTable.PSEdition -ne 'Core')
    Utf8         = [Text.UTF8Encoding]::new($false, $true)
    Ansi         = $ansi
    OfficeEntry  = [regex]::new('^(?:word/(?:document|header\d*|footer\d*|comments|footnotes)\.xml|xl/sharedStrings\.xml|xl/worksheets/sheet\d+\.xml|xl/comments\d*\.xml|ppt/slides/slide\d+\.xml|ppt/notesSlides/notesSlide\d+\.xml|content\.xml)$', $rxOpts)
    OfficeBreak  = [regex]::new('</w:p>|</si>|</c>|</a:p>|</text:p>|<w:tab/>|<w:br/>|</row>', $rxOpts)
    XmlTag       = [regex]::new('<[^>]+>', [Text.RegularExpressions.RegexOptions]::Compiled)
    CtxClean     = [regex]::new('[\r\n\t\x00]+', [Text.RegularExpressions.RegexOptions]::Compiled)
}
if (-not $C.AclMin) { $C.AclMin = 2 }
$showMin = $sevRank[$ShowLevel]

# ---- outputs (open writers - far faster than Export-Csv per row)
$stamp    = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix   = if ($OutputPrefix) { $OutputPrefix } else { $ShareListFile }
$csvPath  = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$prefix.$stamp.findings.csv")
$jsonPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$prefix.$stamp.findings.json")
$errPath  = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$prefix.$stamp.errors.log")
$csvCols  = 'Severity', 'Rule', 'MatchType', 'Exposed', 'OpenTo', 'Path', 'Context', 'SizeKB', 'LastWriteTime', 'Owner', 'Share'
function ConvertTo-CsvLine($values) { ($values | ForEach-Object { '"' + ([string]$_).Replace('"', '""') + '"' }) -join $Delimiter }

Write-Host "Searching Admins : $($da -join ', ')" -ForegroundColor Red
Write-Host "Rules            : $($C.ContentRx.Count) content / $($C.NameRx.Count) name / $($C.DirRx.Count) folder$(if ($NamesOnly) { '   [NAMES ONLY]' })" -ForegroundColor Blue
Write-Host "Login            : $($cred.UserName)" -ForegroundColor Blue
Write-Host "Threads          : $ThrottleLimit   Content cap: $MaxScanMB MB   Live output: $ShowLevel+" -ForegroundColor Blue
Write-Host "Findings         : $csvPath" -ForegroundColor Green
Write-Host "Errors / no-go   : $errPath" -ForegroundColor Green
Write-Host '__________________________________________________________________________'
Write-Host ''

$sw         = [Diagnostics.Stopwatch]::StartNew()
$findings   = [Collections.Generic.List[object]]::new()
$shareAgg   = [ordered]@{}
$connected  = [Collections.Generic.List[string]]::new()
$sevColor   = @{ Critical = 'Red'; High = 'Magenta'; Medium = 'Yellow'; Review = 'DarkCyan' }
$errCount   = 0
$queue      = [Collections.Concurrent.ConcurrentQueue[object]]::new()
$jobs       = [Collections.Generic.List[object]]::new()
$pool       = $null
$csvW       = [IO.StreamWriter]::new($csvPath, $false, [Text.UTF8Encoding]::new($true))
$errW       = [IO.StreamWriter]::new($errPath, $false, [Text.UTF8Encoding]::new($true))
$csvW.WriteLine((ConvertTo-CsvLine $csvCols))

function Write-Err([string]$share, [string]$path, [string]$msg) {
    $script:errCount++
    $errW.WriteLine("$(Get-Date -Format s)`t$share`t$path`t$msg")
}

function Invoke-Item($item) {
    switch ($item.Kind) {
        'Finding' {
            $findings.Add($item)
            $csvW.WriteLine((ConvertTo-CsvLine @($item.Severity, $item.Rule, $item.MatchType, $item.Exposed, $item.OpenTo, $item.Path, $item.Context, $item.SizeKB, $item.LastWriteTime, $item.Owner, $item.Share)))
            if ($sevRank[$item.Severity] -ge $showMin) {
                Write-Host ('[' + $item.Severity.ToUpper() + ']').PadRight(11) -ForegroundColor $sevColor[$item.Severity] -NoNewline
                Write-Host "$($item.Rule) " -ForegroundColor White -NoNewline
                if ($item.Exposed) { Write-Host "(open to: $($item.OpenTo)) " -ForegroundColor Red -NoNewline }
                Write-Host $item.Path -ForegroundColor Yellow
                if ($item.Context) { Write-Host "           $($item.Context)" -ForegroundColor Blue }
            }
        }
        'Error' { Write-Err $item.Share $item.Path $item.Message }
        'Stats' {
            $a = $shareAgg[$item.Share]
            $a.Files += $item.Files; $a.Scanned += $item.Scanned; $a.Findings += $item.Findings; $a.Left--
            if ($item.Status -ne 'OK') { $a.Status = 'Partial' }
            if ($a.Left -eq 0) {
                Write-Host ">> done: $($item.Share) [$($a.Status)] files=$($a.Files) scanned=$($a.Scanned) findings=$($a.Findings)" -ForegroundColor DarkGreen
            }
        }
    }
}

try {
    # ---- connect + split shares into work items (each top-level folder = one item)
    $units = [Collections.Generic.List[object]]::new()
    foreach ($share in $shares) {
        $shareAgg[$share] = @{ Status = 'OK'; Files = 0; Scanned = 0; Findings = 0; Left = 0 }
        Write-Host "Now trying to dig through: $share" -ForegroundColor Red

        $unc = [regex]::Match($share, '^\\\\[^\\]+\\[^\\]+')
        if ($unc.Success -and -not $connected.Contains($unc.Value)) {
            $rc = [TrashPanda.NetConn]::Connect($unc.Value, $cred.UserName, $cred.GetNetworkCredential().Password)
            if ($rc -eq 0) { $connected.Add($unc.Value) }
            elseif ($rc -eq 1219) { Write-Host "  [!] already connected to this server with other credentials - using existing session" -ForegroundColor DarkYellow }
            else {
                $msg = (New-Object ComponentModel.Win32Exception ([int]$rc)).Message
                Write-Host "  [x] connect failed: $msg" -ForegroundColor Red
                Write-Err $share $share "Connect failed: Win32 $rc ($msg)"
                $shareAgg[$share].Status = 'Failed'
                continue
            }
        }
        if (-not [IO.Directory]::Exists($share)) {
            Write-Host "  [x] unable to access" -ForegroundColor Red
            Write-Err $share $share 'Unable to access (does not exist or access denied)'
            $shareAgg[$share].Status = 'Failed'
            continue
        }

        $rootUnit = @{ Path = $share; Share = $share; Recurse = $false; Depth = 0 }
        $units.Add($rootUnit); $shareAgg[$share].Left++
        try {
            foreach ($d in [IO.DirectoryInfo]::new($share).EnumerateDirectories()) {
                if ($C.ExcludeDirs.Contains($d.Name)) { continue }
                $units.Add(@{ Path = $d.FullName; Share = $share; Recurse = $true; Depth = 1 }); $shareAgg[$share].Left++
            }
        } catch {
            $rootUnit.Recurse = $true   # could not split - let one worker walk it all
            Write-Err $share $share "Top-level listing failed: $($_.Exception.Message)"
        }
    }

    # ---- runspace pool
    $iss  = [initialsessionstate]::CreateDefault()
    $pool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit, $iss, $Host)
    $pool.Open()
    $scanText = $ScanUnit.ToString()
    foreach ($u in $units) {
        $ps = [powershell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($scanText).AddArgument($u).AddArgument($C).AddArgument($queue)
        $jobs.Add([pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Unit = $u; Done = $false })
    }

    $pending = $jobs.Count
    $tick = [Diagnostics.Stopwatch]::StartNew()
    while ($pending -gt 0 -or -not $queue.IsEmpty) {
        $item = $null
        $got = $false
        while ($queue.TryDequeue([ref]$item)) { Invoke-Item $item; $got = $true }

        foreach ($j in $jobs) {
            if ($j.Done -or -not $j.Handle.IsCompleted) { continue }
            try { [void]$j.PS.EndInvoke($j.Handle) } catch { Write-Err $j.Unit.Share $j.Unit.Path "Worker crashed: $($_.Exception.Message)" }
            foreach ($e in $j.PS.Streams.Error) { Write-Err $j.Unit.Share $j.Unit.Path "Worker error: $e" }
            $j.PS.Dispose(); $j.Done = $true; $pending--
        }

        if ($tick.ElapsedMilliseconds -ge 500) {
            $tick.Restart()
            $done = $jobs.Count - $pending
            $filesNow = 0; foreach ($a in $shareAgg.Values) { $filesNow += $a.Files }
            Write-Progress -Activity 'trashPanda is rummaging...' -Status "work items $done/$($jobs.Count)   files $filesNow   findings $($findings.Count)   errors $errCount   $([int]$sw.Elapsed.TotalSeconds)s" -PercentComplete ([int](100 * $done / [Math]::Max(1, $jobs.Count)))
            $csvW.Flush(); $errW.Flush()
        }
        if (-not $got) { Start-Sleep -Milliseconds 50 }
    }
    Write-Progress -Activity 'trashPanda is rummaging...' -Completed
}
finally {
    # runs on Ctrl+C too: stop workers, flush logs, drop SMB sessions
    foreach ($j in $jobs) { if (-not $j.Done) { try { [void]$j.PS.BeginStop($null, $null) } catch { } } }
    if ($pool) { try { $pool.Close(); $pool.Dispose() } catch { } }
    $csvW.Dispose(); $errW.Dispose()
    foreach ($r in $connected) { [void][TrashPanda.NetConn]::Disconnect($r) }
}
$sw.Stop()

# ---- JSON, sorted worst-first (severity, then exposed)
if ($findings.Count) {
    $findings |
        Sort-Object @{ e = { $sevRank[$_.Severity] }; Descending = $true }, @{ e = { $_.Exposed }; Descending = $true }, Path |
        Select-Object $csvCols |
        ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
}

# ---- Dumpster report
$bySev = @{ Critical = 0; High = 0; Medium = 0; Review = 0 }
$exposed = 0; $expHot = 0
foreach ($f in $findings) {
    $bySev[$f.Severity]++
    if ($f.Exposed) { $exposed++; if ($sevRank[$f.Severity] -ge 3) { $expHot++ } }
}
$files = 0; $scanned = 0; $failed = 0
foreach ($a in $shareAgg.Values) { $files += $a.Files; $scanned += $a.Scanned; if ($a.Status -eq 'Failed') { $failed++ } }

Write-Host ''
Write-Host '__________________________________________________________________________'
Write-Host '   ^...^    ' -ForegroundColor Green -NoNewline; Write-Host 'D U M P S T E R   R E P O R T' -ForegroundColor Cyan
Write-Host '  <_* *_>   ' -ForegroundColor Green -NoNewline; Write-Host ("Critical : {0}" -f $bySev.Critical) -ForegroundColor Red
Write-Host '  ¨\_/¨     ' -ForegroundColor Green -NoNewline; Write-Host ("High     : {0}" -f $bySev.High) -ForegroundColor Magenta
Write-Host '   |[[[|    ' -ForegroundColor Green -NoNewline; Write-Host ("Medium   : {0}" -f $bySev.Medium) -ForegroundColor Yellow
Write-Host '   |[[[|    ' -ForegroundColor Green -NoNewline; Write-Host ("Review   : {0}" -f $bySev.Review) -ForegroundColor DarkCyan
Write-Host "   '---'    " -ForegroundColor Green -NoNewline; Write-Host ("Exposed to broad groups: {0}  (Critical/High: {1})" -f $exposed, $expHot) -ForegroundColor Red
Write-Host ''
$rate = if ($sw.Elapsed.TotalSeconds -gt 0) { [int]($files / $sw.Elapsed.TotalSeconds) } else { 0 }
Write-Host ("Shares: {0} ok / {1} failed   Files: {2} ({3}/s)   Content-scanned: {4}   Errors: {5}   Time: {6:hh\:mm\:ss}" -f ($shareAgg.Count - $failed), $failed, $files, $rate, $scanned, $errCount, $sw.Elapsed) -ForegroundColor Gray
if ($findings.Count) {
    Write-Host "CSV : $csvPath" -ForegroundColor Green
    Write-Host "JSON: $jsonPath" -ForegroundColor Green
} else {
    Write-Host 'Nothing found. Clean bins! (or check the error log for access denied)' -ForegroundColor Green
}
if ($errCount) { Write-Host "Errors / coverage gaps: $errPath" -ForegroundColor DarkYellow }
#endregion
