# DomainScope implementation plan

**Goal** — Deliver a Windows executable that helps administrators review Active Directory (AD), DNS and SMB permissions using approved inventory exports. Assessment runs offline by default. Live networking is limited to explicit commands: `smb-probe` makes one bounded TCP/445 check for eligible asset rows, `smb-enum` negotiates SMB2, attempts one anonymous or operator-supplied login, lists share metadata, and attempts one tree connect per advertised share for eligible asset rows, and `auto` detects the local IPv4/domain/DNS configuration, discovers domain controllers, plans a bounded target list (local subnet capped at `/24`, explicit CIDRs limited by `--max-hosts`), requires operator scope approval, and then runs `smb-enum`. Manifest-scoped IP ranges only filter existing asset records and are never expanded. No command resolves additional hosts beyond DC discovery, follows DFS referrals, enumerates directories, reads or writes files, searches file contents, or collects credentials.

## Architecture

The controller starts one assessment per run. All inputs pass through the same validation step. Independent reporting and graph export paths let administrators review findings even when graph validation fails.

```mermaid
flowchart TD
    UI["Windows CLI or optional WPF interface"] --> Run["Assessment controller"]
    Scope["Approved domains and CIDR ranges"] --> Run
    Run --> Gate["Validate scope and allowed fields"]
    A["Asset and DNS exports"] --> Gate
    B["Directory and GPO exports"] --> Gate
    C["SMB permissions and redacted DLP reports"] --> Gate
    Gate -->|Accepted| Norm["Normalize records and resolve identities"]
    Gate -->|Rejected counts| Audit["Local audit log"]
    Run --> Audit
    Norm --> Store[("Encrypted assessment database")]
    Store --> Review["Review permissions and policy findings"]
    Store --> Graph["Build supported directory relationships"]
    Review --> Report["HTML, CSV and JSON reports"]
    Graph --> Check{"Schema valid?"}
    Check -->|Yes| Export["BloodHound import file"]
    Check -->|No| Errors["Validation report"]
    classDef input fill:#e0f2fe,stroke:#0369a1,color:#0c4a6e
    classDef output fill:#dcfce7,stroke:#15803d,color:#14532d
    classDef warning fill:#fef3c7,stroke:#b45309,color:#78350f
    class A,B,C,Scope input
    class Report,Export output
    class Errors,Check warning
```

## Inputs and boundaries

| Source | Accepted information | Handling rule |
| --- | --- | --- |
| Assessment manifest | Assessment ID, approved domains, CIDR ranges, input files, retention period | Stop on empty or invalid scope |
| Asset and DNS inventory | Asset ID, hostname, IP, recorded server roles | Include domain controllers and DNS servers only when the inventory confirms their roles |
| Directory export | Stable object IDs, object types, group memberships, organizational units, GPO links | Match by stable ID within the approved domain. Flag missing references |
| SMB permission report | Asset ID, share ID, trustee ID, allow or deny, rights | Keep share permissions distinct from filesystem permissions |
| Data loss prevention (DLP) report | Finding ID, share ID, category, severity, observation date | Reject evidence snippets, matched values and unapproved fields |

Require an in-scope asset for each share and a known share for each DLP finding. Exclude unresolved records from conclusions and count them in the coverage report. Never infer effective access from share permissions alone.

Live SMB commands use only manifest assets, except `auto`, which builds its own bounded, deduplicated target list from local interface/DNS configuration, AD LDAP SRV domain-controller discovery, the local `/24` subnet (unless disabled), and explicit `--cidr` ranges capped by `--max-hosts`. `auto` displays the planned scope and requires explicit interactive approval or `--yes` before any SMB connection. Passwords for optional authenticated share enumeration are supplied through an environment variable or an interactive masked prompt and are never written to output or audit. Directory listing, file reads/writes, DFS referral traversal, file-content credential searches, stealth operations and credential collection remain prohibited.

## Implementation sequence

| Stage | Build | Acceptance test |
| --- | --- | --- |
| 1. Foundation | C# on .NET 10 LTS, Windows CLI, manifest reader and synthetic fixtures | Invalid scope stops the run before any records are written |
| 2. Import | Read versioned CSV and JSON exports, validate fields and apply scope | Mixed input includes only approved records. Rejected values never appear in logs |
| 3. Storage | Normalize IDs, record source and timestamp, deduplicate records in encrypted SQLite | Importing a fixture twice produces identical object and relationship counts |
| 4. Assessment | Flag broad share grants, missing policy evidence and redacted DLP alerts for review | Each finding includes its evidence reference, uncertainty and suggested owner action |
| 5. Reports | Generate HTML summaries and CSV and JSON details | Totals reconcile with accepted, excluded and unresolved records. Escape HTML and prevent spreadsheet formula execution |
| 6. Graph export | Select a supported BloodHound CE version and ingestion format, then validate the export | Import a synthetic graph in an isolated test instance and verify IDs, counts and relationship directions |
| 7. Release | Publish a signed, self-contained Windows x64 executable and a sample assessment | Run on a clean Windows VM without a preinstalled .NET runtime. Verify signature, cancellation and cleanup |

Add a WPF interface after the CLI passes acceptance tests. Both interfaces should call the same assessment controller.

## Data and reporting decisions

- **Coverage** — Show source dates, missing inputs and rejected counts before findings. Mark missing evidence as unknown.
- **Findings** — Include severity, affected object, evidence reference, recommended action and review status. For example, a broad write grant should prompt the share owner to verify business need and filesystem restrictions.
- **Graph compatibility** — Maintain a versioned mapping from internal object and relationship types to the selected ingestion schema. Keep unsupported SMB and DLP findings in the separate reports. Block graph publication on schema errors and list the affected record IDs.
- **Storage** — Use an encryption-capable SQLite provider with keys protected by Windows DPAPI. Restrict output folders to the assessment operator. Treat exported reports as sensitive and apply the manifest retention period.
- **Audit** — Record run ID, operator, timestamps, source identifiers, counts and completion status. Exclude raw rows and sensitive values.

## First end-to-end test

Create synthetic data with two approved hosts, one excluded host, one group, one member, one linked policy and one share with a broad write grant. Add one redacted DLP alert for that share. Verify that the report shows two hosts, one permission review and one DLP alert. Confirm the excluded host appears nowhere in the outputs except in aggregate counts.

Repeat with a broken relationship reference. The report should identify incomplete coverage and the graph exporter should withhold the invalid file.

## Release checklist

- [ ] Verify offline assessment with networking disabled and verify `smb-probe`, `smb-enum` and `auto` stay within their approved/bounded scope, disable DFS referrals, make no file-content searches, and keep credentials out of reports and audit.
- [ ] Test scope boundaries, malformed input, duplicates and missing sources.
- [ ] Confirm a synthetic forbidden value never reaches logs, storage or reports.
- [ ] Record the tested BloodHound CE version and attach import test results.
- [ ] Document supported Windows versions, export handling and data deletion.
- [ ] Publish the signed executable, checksum, sample manifest and operator guide.
