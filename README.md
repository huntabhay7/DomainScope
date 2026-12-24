# DomainScope

DomainScope is a Windows CLI for validating approved assessment scope and recording metadata-only audit entries. Offline assessment never needs networking. The explicit `smb-probe` and `smb-enum` commands connect only to eligible asset rows declared in the manifest's inventory export, after both the hostname domain and IP CIDR pass scope validation. The `auto` command detects the local IPv4/domain configuration, discovers domain controllers and DNS servers, plans a bounded SMB target list, asks for scope approval, and then runs the same share-enumeration logic.

- `smb-probe` makes one bounded TCP connection attempt to port 445 per unique eligible target. It does not perform SMB authentication.
- `smb-enum` negotiates SMB2, attempts one login (anonymous by default, or one operator-supplied account), lists share metadata, and attempts one tree connect per advertised share to record whether it was accepted. It does not follow DFS referrals, list directories, read or write files, search for credentials, or log passwords. Credential collection is out of scope.
- `auto` reads local interface/DNS/domain settings through .NET networking APIs, optionally queries the AD `_ldap._tcp.dc._msdcs.<domain>` SRV record, adds configured DNS servers and a bounded local subnet target set, confirms the planned scope with the operator, and then runs the scoped SMB share enumeration. Automatic subnet enumeration is capped at the local `/24`; explicit `--cidr` ranges must fit within `--max-hosts`. It never lists directories, reads or writes files, searches for credentials, follows DFS referrals, or logs passwords.

## Portable build

The self-contained Windows x64 executable is `release/DomainScope.exe`. It includes the .NET runtime and does not require .NET to be installed on the target computer. Windows extracts bundled runtime components when the executable starts.

## Commands

```powershell
.\release\DomainScope.exe validate --manifest .\fixtures\sample\manifest.json
.\release\DomainScope.exe assess --manifest .\fixtures\sample\manifest.json --output .\assessment-output
.\release\DomainScope.exe smb-probe --manifest .\fixtures\sample\manifest.json --output .\smb-probe.csv
.\release\DomainScope.exe smb-enum --manifest .\fixtures\sample\manifest.json --output .\smb-enum.csv
.\release\DomainScope.exe auto --output .\auto-output
```

`validate` checks the manifest scope and confirms each declared input is a relative CSV or JSON file under the manifest directory. `assess` currently validates scope and writes metadata-only `audit.jsonl`; inventory import, findings, reports, database encryption, and graph export remain planned work.

`auto` detects the local IPv4 interfaces, DNS servers and default domain (`--domain`, otherwise `USERDOMAIN`/`USERDNSDOMAIN`/interface DNS suffix), discovers domain controllers via the AD LDAP SRV record, and plans targets made up of discovered DCs, configured DNS servers, the local interface's `/24` subnet (unless `--no-subnet` is passed), and any explicit `--cidr` ranges. The target list is deduplicated, excludes the local interface address, and must fit within `--max-hosts` (default 512, maximum 4096). Each explicit CIDR must also fit within `--max-hosts`. The planned scope is displayed and requires interactive `[y/N]` approval, or `--yes` when standard input is redirected; otherwise the workflow stops before any SMB connection. It writes `discovery.json`, `smb-enum.csv` and `audit.jsonl` into the output directory.

For `auto`, a username can be supplied with `--username`; the password comes from `--password-env`, or from an interactive masked prompt when run interactively. No `--password` flag exists. The password is used only for the SMB login and is never written to reports or audit logs.

Both SMB commands require an `assets` CSV with `hostname` and `ip` columns. They probe only rows whose hostname belongs to an approved domain and whose IP belongs to an approved CIDR. CIDRs are never expanded and hostnames are never resolved to additional addresses. The default target cap is 512 unique host/IP pairs, with a hard maximum of 4096; a run stops before any connection if the cap would be exceeded. Metadata-only audit counts are written to `audit.jsonl` beside the report.

`smb-probe` writes `hostname,ip,port,status,observedUtc`.

`smb-enum` writes `hostname,ip,rowType,shareName,shareType,shareFlags,status,detail,observedUtc`. Host rows report `closed`, `timeout`, `negotiate_failed`, `auth_failed`, `share_enum_failed`, `protocol_error`, or `enumerated`. Share rows report the share name, type, special/temporary flags, server comment in `detail`, and `tree_connect_ok`, `access_denied`, `not_found`, `session_rejected`, or an error code. A successful tree connect only shows that the share connection was accepted; it does not prove filesystem read or write access.

To use a single account for authenticated share enumeration, pass the password through an environment variable rather than the command line. The value is used only for the SMB login and is never written to reports or audit logs:

```powershell
$env:DS_SMB_PASSWORD = '<password>'
.\release\DomainScope.exe smb-enum --manifest .\fixtures\sample\manifest.json --output .\smb-enum.csv --domain CORP --username svc-review --password-env DS_SMB_PASSWORD
```

A rejected manifest returns exit code 2. Usage errors, including an unset password environment variable, return exit code 1. File/report I/O failures return exit code 3. Successful validation, assessment, or SMB enumeration returns 0.

## Design references

Scoped discovery, share-metadata reporting, and authenticated share-enumeration ideas are taken from [NetExec](https://github.com/Pennyw0rth/NetExec), [NetworkHound](https://github.com/mordavid/NetworkHound), and [PingCastle](https://www.pingcastle.com/). [Snaffler](https://github.com/SnaffCon/Snaffler)-style file-content searches for credential material are intentionally excluded.

## Build

Requires the .NET 10 SDK or later:

```powershell
.\build-portable.cmd
```

The build script publishes a self-contained, single-file `win-x64` executable to `release/DomainScope.exe` and writes its SHA-256 checksum.
