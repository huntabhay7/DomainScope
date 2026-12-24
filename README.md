# DomainScope

DomainScope is a Windows CLI for validating approved assessment scope and recording metadata-only audit entries. Offline assessment never needs networking. The explicit `smb-probe` and `smb-enum` commands connect only to eligible asset rows declared in the manifest's inventory export, after both the hostname domain and IP CIDR pass scope validation.

- `smb-probe` makes one bounded TCP connection attempt to port 445 per unique eligible target. It does not perform SMB authentication.
- `smb-enum` negotiates SMB2, attempts one login (anonymous by default, or one operator-supplied account), lists share metadata, and attempts one tree connect per advertised share to record whether it was accepted. It does not follow DFS referrals, list directories, read or write files, search for credentials, or log passwords. Credential collection is out of scope.

## Portable build

The self-contained Windows x64 executable is `release/DomainScope.exe`. It includes the .NET runtime and does not require .NET to be installed on the target computer. Windows extracts bundled runtime components when the executable starts.

## Commands

```powershell
.\release\DomainScope.exe validate --manifest .\fixtures\sample\manifest.json
.\release\DomainScope.exe assess --manifest .\fixtures\sample\manifest.json --output .\assessment-output
.\release\DomainScope.exe smb-probe --manifest .\fixtures\sample\manifest.json --output .\smb-probe.csv
.\release\DomainScope.exe smb-enum --manifest .\fixtures\sample\manifest.json --output .\smb-enum.csv
```

`validate` checks the manifest scope and confirms each declared input is a relative CSV or JSON file under the manifest directory. `assess` currently validates scope and writes metadata-only `audit.jsonl`; inventory import, findings, reports, database encryption, and graph export remain planned work.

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
