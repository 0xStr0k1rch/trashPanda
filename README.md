```
                                                                      ^...^
 ______  ____    ____  _____ __ __  ____   ____  ____   ___     ____ <_* *_>
|      ||    \  /    |/ ___/|  |  ||    \ /    ||    \ |   \   /    | ¨\_/¨==^== 
|      ||  D  )|  o  (   \_ |  |  ||  o  )  o  ||  _  ||    \ |  o  |==^== |[[[|
|_|  |_||    / |     |\__  ||  _  ||   _/|     ||  |  ||  D  ||     ||[[[| |[[[|
  |  |  |    \ |  _  |/  \ ||  |  ||  |  |  _  ||  |  ||     ||  _  ||[[[| |[[[|
  |__|  |__|\_||__|__| \___||__|__||__|  |__|__||__|__||_____||__|__|'---' '---'
                                               Happy Dumpster Diving! @str0k1rch
```

trashPanda is a basic tooling/ps-script written for newer versions of Powershell.
it's purpose perform crawling in a microsoft AD and local-PC enviroment to find interesting files, configs and whatnot.
It searches for RegExp strings specified within the script so be happy to change the preset to
fit your needs!. The tooling is intended to be used by cybersecurity professionals, Blue teamers and Red teamers alike.

It's a simpler version of https://github.com/SnaffCon/Snaffler which can be used even on a non domain-joined PC which Snaffler requires..
Perfect from an Windows attack host for example!

No extra modules needed, it's all baked in. The ActiveDirectory module is only handy for ONE optional step (grabbing your domain admins, see below).

**Which panda do i run?**

There are two flavours now, pick whatever fits the job:

* **trashPanda-ng.ps1** — the classic. A single, short script you can read top to bottom and edit in 30 seconds. Same soul as the original, just with the bugs squashed, a lot more filetypes, and a prettier banner. If in doubt, start here.
* **trashPanda-turbo.ps1** — the same raccoon but with a bigger engine. Multithreaded, scans inside Office docs, checks who can actually READ each hit (NTFS ACLs), and spits out CSV/JSON. Use this when you're pointing it at big shares and want speed + sortable output.

Both prompt you for credentials and take the exact same sharelist.

**Honorable mention: trashPanda.ps1** — the OG. The original 150-ish line script that started it all. It still works and it's still here for the nostalgia (and it's a nice short read if you want to see how the whole thing began). ng is basically where it grew up, but the classic isn't going anywhere.
```
Invoke-WebRequest https://raw.githubusercontent.com/0xStr0k1rch/trashPanda/main/trashPanda.ps1 -OutFile trashPanda.ps1
```

**Installation Powershell**
```
Invoke-WebRequest https://raw.githubusercontent.com/0xStr0k1rch/trashPanda/main/trashPanda-ng.ps1 -OutFile trashPanda-ng.ps1
Invoke-WebRequest https://raw.githubusercontent.com/0xStr0k1rch/trashPanda/main/trashPanda-turbo.ps1 -OutFile trashPanda-turbo.ps1
```

**Usage**

This tool was written to be used in conjunction with PingCastle and the -shares switch. Any other AD share enumeration work fine aswell. 
The structure of the shares file is supposed to look like the example below. Blank lines and #comments are ignored now, so you can scribble notes in there.

```
\\dc.contoso.local\share1
\\dc.contoso.local\share2
\\files.contoso.local\share1$
\\files.contoso.local\share2$
\\secrets.contoso.local\share1$
C:\
D:\
```

Change the $domainAdmins variable to specify what domainadmins you want to look for.
You can fetch the the actual targets by running this command below (if ActiveDirectory module is present ofc).

In **trashPanda-ng.ps1** put the output within the single-quotes with each user separated by a | pipe:
```
(Get-ADGroupMember -Identity "Domain Admins" -Recursive | Get-ADUser | Select-Object -ExpandProperty SamAccountName) -join '|'
```
```
$domainAdmins = '(?i)\b(admin1|admin2|admin3|admin4)\b'
```

In **trashPanda-turbo.ps1** it's a plain list inside Get-tpDefaultConfig instead, drop the names in there:
```
DomainAdmins = @('admin1', 'admin2', 'admin3', 'admin4')
```

Run the script, it will then prompt you for the credentials to be used (cancel the prompt = it bails, no creds no digging):
```
.\trashPanda-ng.ps1 "C:\Path\To\Your\ShareList.txt"
```
```
.\trashPanda-turbo.ps1 "C:\Path\To\Your\ShareList.txt"
```

The scripts output their findings in the same location as your sharelist file.
* **ng** writes `<sharelist>.log` (content hits) and `<sharelist>.files.log` (interesting filenames).
* **turbo** writes a timestamped `<sharelist>.<time>.findings.csv`, a `.findings.json` sorted worst-first, and a `.errors.log` of everything it couldn't read (access denied = your coverage gaps).

**A few handy turbo switches**
```
.\trashPanda-turbo.ps1 .\shares.txt -ThrottleLimit 24     # more threads, SMB is latency-bound so crank it
.\trashPanda-turbo.ps1 .\shares.txt -NamesOnly            # fastest triage pass, never opens a file
.\trashPanda-turbo.ps1 -ExportConfig .\tp.json           # dump all the rules to a json, edit, then:
.\trashPanda-turbo.ps1 .\shares.txt -ConfigFile .\tp.json
```

**What's new since v1**
* case-insensitive matching for real (no more [sS][pP] juggling), so KEY=, Password and ADMIN1 all hit
* heaps more filetypes: ssh/pgp keys, kdbx & other vaults, kirbi/keytab, vm disks & memory dumps, backups (veeam/acronis/.bkf/.wim), tfstate, pcap, unattend.xml, web.config, GPP Groups.xml, .env and friends
* new content patterns: private keys (incl. OpenSSH/EC), GPP cpassword, AWS/Azure/GitHub/Slack tokens, JWTs, net use creds, ConvertTo-SecureString -AsPlainText...
* swedish filename keywords too (losenord, inlogg, kontouppgift, hemlig, nyckel)
* reads hidden files, handles [brackets] in filenames, skips binaries so it doesn't choke, and local C:\ paths work now
* **turbo only:** multithreaded, scans inside docx/xlsx/pptx, flags files readable by Everyone / Authenticated Users / Domain Users, and CSV/JSON output

How does it look?
![bild](https://github.com/0xStr0k1rch/trashPanda/assets/130508141/2c812186-3ca9-4326-8db1-7f725f2b7259)

**trashPanda-ng.ps1** keeps the same colour scheme as the original:
```
GREEN = Interesting files
YELLOW = File match with $searchString Match
BLUE = Content of the file marked above
RED = flags for a match with $domainAdmins
```

**trashPanda-turbo.ps1** colours by severity instead, and tells you when something is wide open:
```
CRITICAL = red      (private keys, ntds.dit, cpassword, cloud keys...)
HIGH     = magenta  (passwords, connection strings, DA references, key material...)
MEDIUM   = yellow   (db dumps, remote-access configs, config/source files...)
REVIEW   = cyan     (keyword-only / low confidence, eyeball these)
(open to: ...)      = red, means broad groups can read that file. fix these first.
```
![bild](https://github.com/0xStr0k1rch/trashPanda/assets/130508141/61e73cac-9807-4d30-b517-dec9d7810f7b)

One last thing, a recursive crawl that reads file contents across every share looks exactly like attacker share enumeration (think Snaffler). Give your SOC a heads up before you run it so you don't scare anyone / trip canaries.

Happy Diving!
@str0k1rch
