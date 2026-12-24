# DomainScope

DomainScope is a Windows CLI for validating approved assessment scope and recording metadata-only audit entries. Inventory assessment stays offline. The explicit `smb-probe` command checks TCP port 445 only for eligible assets from the declared inventory. It never performs SMB authentication or reads shares, files, or credentials.

## Portable build

The self-contained Windows x64 executable is `release/DomainScope.exe`. It includes the .NET runtime and does not require .NET to be installed on the target computer. Windows extracts bundled runtime components when the executable starts.

## Commands

```powershell
.\release\DomainScope.exe validate --manifest .\fixtures\sample\manifest.json
.\release\DomainScope.exe assess --manifest .\fixtures\sample\manifest.json --output .\assessment-output
.\release\DomainScope.exe smb-probe --manifest .\fixtures\sample\manifest.json --output .\smb-probe.csv
```

`validate` checks the manifest scope and confirms each declared input is a relative CSV or JSON file under the manifest directory. `assess` currently validates scope and writes metadata-only `audit.jsonl`; inventory import, findings, reports, database encryption, and graph export remain planned work.

`smb-probe` requires an `assets` CSV with `hostname` and `ip` columns. It probes only rows whose hostname belongs to an approved domain and whose IP belongs to an approved CIDR. It does not expand CIDRs or resolve additional hosts. The default limit is 512 unique targets, with a hard maximum of 4096; probing stops before any connection if the limit would be exceeded. Each target receives one bounded TCP connection attempt to port 445. The CSV records hostname, IP, port, status, and observation time. Metadata-only audit counts are written beside the report. Credentials, share names, and file contents are never collected.

A rejected manifest returns exit code 2. Usage errors return exit code 1. Successful validation or assessment returns 0.

## Build

Requires the .NET 10 SDK or later:

```powershell
.\build-portable.cmd
```

The build script publishes a self-contained, single-file `win-x64` executable to `release/DomainScope.exe`.

