# DomainScope

DomainScope is an offline Windows CLI for validating approved assessment scope and recording metadata-only audit entries. It does not perform live network scanning or collect credentials.

## Portable build

The self-contained Windows x64 executable is `release/DomainScope.exe`. It includes the .NET runtime and does not require .NET to be installed on the target computer. Windows extracts bundled runtime components when the executable starts.

## Commands

```powershell
.\release\DomainScope.exe validate --manifest .\fixtures\sample\manifest.json
.\release\DomainScope.exe assess --manifest .\fixtures\sample\manifest.json --output .\assessment-output
```

`validate` checks the manifest scope and confirms each declared input is a relative CSV or JSON file under the manifest directory. `assess` currently validates scope and writes metadata-only `audit.jsonl`; inventory import, findings, reports, database encryption, and graph export remain planned work.

A rejected manifest returns exit code 2. Usage errors return exit code 1. Successful validation or assessment returns 0.

## Build

Requires the .NET 10 SDK or later:

```powershell
.\build-portable.cmd
```

The build script publishes a self-contained, single-file `win-x64` executable to `release/DomainScope.exe`.

