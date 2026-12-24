using System.Text;
using DomainScope.Core;

var root = FindFixturesRoot();
var passed = 0;
var failed = 0;

void Check(bool condition, string name)
{
    if (condition)
    {
        passed++;
        Console.WriteLine($"PASS {name}");
    }
    else
    {
        failed++;
        Console.WriteLine($"FAIL {name}");
    }
}

// 1. Valid scope normalizes domains and CIDR ranges and resolves all declared inputs.
var validPath = Path.Combine(root, "sample", "manifest.json");
var parsed = ManifestReader.Load(validPath);
Check(parsed.IsValid, "sample manifest parses strictly");
var validated = ScopeValidator.Validate(parsed.Manifest!, Path.GetDirectoryName(validPath)!);
Check(validated.IsValid, "sample scope validates");
Check(validated.Scope!.ApprovedDomains.SequenceEqual(["corp.example.com", "dmz.example.com"]),
    "domains normalized to lowercase");
Check(validated.Scope.CidrRanges.SequenceEqual(["10.10.0.0/24", "10.20.0.0/24"]),
    "CIDR ranges normalized");
Check(validated.Scope.InputFiles.Count == 6, "all six input roles resolved");

// 2. Invalid scope stops the controller before any records are written.
var invalidPath = Path.Combine(root, "invalid-scope", "manifest.json");
var output = UniqueTempDir();
var stdout = new StringWriter();
var stderr = new StringWriter();
var code = AssessmentController.Execute(invalidPath, output, stdout, stderr);
Check(code == AssessmentController.ExitInvalidScope, "invalid scope returns exit code 2");
var auditPath = Path.Combine(output, "audit.jsonl");
Check(File.Exists(auditPath), "rejection recorded in audit log");
Check(Directory.GetFiles(output).Length == 1, "no assessment records written on rejection");
Check(stderr.ToString().Contains("scope_rejected") == false, "rejection reasons are safe");

// 3. Forbidden values never reach logs, storage or reports.
const string secret = "SECRET_SNIPPET_DO_NOT_LEAK_9137";
var forbiddenPath = Path.Combine(root, "forbidden-field", "manifest.json");
var secretOutput = UniqueTempDir();
var secretStdout = new StringWriter();
var secretStderr = new StringWriter();
var forbiddenCode = AssessmentController.Execute(forbiddenPath, secretOutput, secretStdout, secretStderr);
Check(forbiddenCode == AssessmentController.ExitInvalidScope, "unapproved field rejected");
var secretAudit = File.ReadAllText(Path.Combine(secretOutput, "audit.jsonl"));
Check(!secretStdout.ToString().Contains(secret) &&
      !secretStderr.ToString().Contains(secret) &&
      !secretAudit.Contains(secret), "forbidden value never appears in output or audit");

// 4. Valid manifest succeeds through the controller and writes only audit metadata.
var acceptedOutput = UniqueTempDir();
var acceptedStdout = new StringWriter();
var acceptedStderr = new StringWriter();
Check(AssessmentController.Execute(validPath, acceptedOutput, acceptedStdout, acceptedStderr)
      == AssessmentController.ExitOk, "valid manifest accepted by controller");
Check(Directory.GetFiles(acceptedOutput).Length == 1, "foundation stage writes audit only");

// 5. CSV fields neutralize spreadsheet formula prefixes and quote delimiters.
Check(CsvField.Escape("plain") == "plain", "plain CSV field is unchanged");
Check(CsvField.Escape("=cmd|' /C calc'!A0") == "\"'=cmd|' /C calc'!A0\"", "formula prefix is quoted and guarded");
Check(CsvField.Escape("a,b") == "\"a,b\"", "comma field is quoted");
Check(CsvField.Escape("he said \"hi\"") == "\"he said \"\"hi\"\"\"", "quotes are doubled");

// 6. SMB target selection keeps only approved unique host/IP pairs and enforces the cap.
var selectorManifest = new NormalizedScope
{
    AssessmentId = "SELECT-01",
    Operator = "tester",
    ApprovedDomains = ["corp.example.com"],
    CidrRanges = ["10.10.0.0/24"],
    InputFiles = new Dictionary<string, string>(),
    RetentionDays = 30
};
var selectorDir = UniqueTempDir();
var selectorInventory = Path.Combine(selectorDir, "assets.csv");
File.WriteAllText(selectorInventory,
    "assetId,hostname,ip,recordedRoles\n" +
    "1,web.corp.example.com,10.10.0.5,web\n" +
    "2,evil.example.com,10.10.0.6,web\n" +
    "3,app.corp.example.com,10.20.0.7,app\n" +
    "4,web2.corp.example.com,10.10.0.5,web\n" +
    "5,not a host,10.10.0.8,web\n" +
    "6,broken.corp.example.com,10.10.0.999,web\n" +
    "7,db.corp.example.com,10.10.0.9,db\n");
var selectorCounts = new Dictionary<string, int>
{
    ["rowsRead"] = 0,
    ["invalidRows"] = 0,
    ["outOfScopeRows"] = 0,
    ["duplicateRows"] = 0,
    ["eligibleTargets"] = 0
};
var selectedTargets = new List<SmbTarget>();
var selectorError = SmbTargetSelector.SelectTargets(selectorInventory, selectorManifest, 10,
    selectorCounts, selectedTargets);
Check(selectorError is null, "SMB target selection accepts valid inventory rows");
Check(selectedTargets.Select(t => t.Hostname).SequenceEqual(["web.corp.example.com", "db.corp.example.com"]),
    "SMB target selection keeps only unique in-scope host/IP pairs");
Check(selectorCounts["rowsRead"] == 7 && selectorCounts["invalidRows"] == 2 &&
      selectorCounts["outOfScopeRows"] == 2 && selectorCounts["duplicateRows"] == 1 &&
      selectorCounts["eligibleTargets"] == 2, "SMB target selection counts are exact");
var cappedTargets = new List<SmbTarget>();
var cappedCounts = new Dictionary<string, int>
{
    ["rowsRead"] = 0, ["invalidRows"] = 0, ["outOfScopeRows"] = 0,
    ["duplicateRows"] = 0, ["eligibleTargets"] = 0
};
Check(SmbTargetSelector.SelectTargets(selectorInventory, selectorManifest, 1, cappedCounts, cappedTargets)
      is not null, "SMB target selection rejects inventories over --max-hosts");

// 7. Empty sample inventory produces header-only live reports without network connections.
var probeCsv = Path.Combine(UniqueTempDir(), "smb-probe.csv");
var probeStdout = new StringWriter();
var probeStderr = new StringWriter();
var probeCode = await SmbProbe.ExecuteAsync(validPath, probeCsv, 500, 10, probeStdout, probeStderr);
Check(probeCode == AssessmentController.ExitOk && File.Exists(probeCsv) &&
      File.ReadLines(probeCsv).First() == "hostname,ip,port,status,observedUtc" &&
      File.ReadLines(probeCsv).Count() == 1, "smb-probe writes header-only report for empty inventory");
var enumCsv = Path.Combine(UniqueTempDir(), "smb-enum.csv");
var enumStdout = new StringWriter();
var enumStderr = new StringWriter();
var enumCode = await SmbEnumerator.ExecuteAsync(validPath, enumCsv, 1000, 10, null, null, null,
    enumStdout, enumStderr);
Check(enumCode == AssessmentController.ExitOk && File.Exists(enumCsv) &&
      File.ReadLines(enumCsv).First() ==
      "hostname,ip,rowType,shareName,shareType,shareFlags,status,detail,observedUtc" &&
      File.ReadLines(enumCsv).Count() == 1, "smb-enum writes header-only report for empty inventory");

// 8. Auto discovery detects default domains and builds a bounded, deduplicated target plan.
Check(AutoDiscovery.TryDetectDomains([], "Corp.Example.com", out var detectedLogin,
          out var detectedDns, out var detectedError) &&
      detectedLogin == "corp.example.com" && detectedDns == "corp.example.com" &&
      detectedError is null, "auto default domain normalizes an explicit domain override");
Check(!AutoDiscovery.TryDetectDomains([], "not a domain", out _, out _, out _),
    "auto rejects an invalid domain override");
var autoInterfaces = new List<LocalInterfaceInfo>
{
    new() { Interface = "Ethernet", Address = "10.10.0.5", PrefixLength = 24, Network = "10.10.0.0/24" },
    new() { Interface = "Lab", Address = "192.168.5.7", PrefixLength = 16, Network = "192.168.0.0/16" }
};
var autoDcs = new List<DiscoveredHost>
{
    new() { Hostname = "dc01.corp.example.com", Ip = "10.10.0.10", Roles = ["dc"] }
};
var autoDnsHosts = new List<DiscoveredHost>
{
    new() { Hostname = "dc01.corp.example.com", Ip = "10.10.0.10", Roles = ["dns"] },
    new() { Hostname = "dns2.corp.example.com", Ip = "10.10.0.11", Roles = ["dns"] }
};
var autoPlan = AutoTargetPlanner.Build(autoInterfaces, autoDcs, autoDnsHosts,
    ["10.20.0.0/30"], includeLocalSubnet: true, maxHosts: 1024);
Check(autoPlan.IsValid && autoPlan.Targets.Count == 508,
    "auto plan enumerates bounded subnets, explicit CIDR and deduplicated hosts");
Check(autoPlan.DomainControllerTargets == 1 && autoPlan.DnsTargets == 2 &&
      autoPlan.LocalSubnetTargets == 506 && autoPlan.CidrTargets == 2,
      "auto plan role counts are exact");
Check(autoPlan.Targets.First(t => t.Ip == "10.10.0.10").Roles
      .SequenceEqual(["dc", "dns", "subnet"]), "auto plan merges roles for the same IP");
Check(autoPlan.Targets.Any(t => t.Ip == "10.10.0.5") == false,
    "auto plan excludes the local interface address");
Check(autoPlan.Targets.Any(t => t.Ip == "192.168.6.1") == false,
    "auto plan limits a wide local interface subnet to its local /24");
Check(autoPlan.Targets.Any(t => t.Ip == "10.20.0.1" && t.Roles.Contains("cidr")) &&
      autoPlan.Targets.Any(t => t.Ip == "10.20.0.2" && t.Roles.Contains("cidr")) &&
      autoPlan.Targets.Any(t => t.Ip == "10.20.0.0") == false,
      "auto plan enumerates usable hosts from an explicit CIDR");
var tooManyTargets = AutoTargetPlanner.Build(autoInterfaces, [], [], [], true, 100);
Check(!tooManyTargets.IsValid && tooManyTargets.Error!.Contains("exceed"),
    "auto plan rejects target sets over --max-hosts");
var tooWideCidr = AutoTargetPlanner.Build([], [], [], ["10.20.0.0/16"], false, 512);
Check(!tooWideCidr.IsValid && tooWideCidr.Error!.Contains("expands"),
    "auto plan rejects an explicit CIDR wider than --max-hosts");

// 9. Auto rejects invalid CIDR before discovery, and direct target enumeration writes its own report.
var invalidAutoDir = Path.Combine(UniqueTempDir(), "auto");
var invalidAutoStdout = new StringWriter();
var invalidAutoStderr = new StringWriter();
var invalidAutoCode = await AutoRecon.ExecuteAsync(invalidAutoDir, null, null, null,
    ["10.300.0.0/24"], includeLocalSubnet: false, assumeYes: true, 1000, 10,
    invalidAutoStdout, invalidAutoStderr);
Check(invalidAutoCode == AssessmentController.ExitUsage && !Directory.Exists(invalidAutoDir),
    "auto rejects invalid CIDR before touching the network or output directory");
var directDir = UniqueTempDir();
var directCsv = Path.Combine(directDir, "smb-enum.csv");
var directStdout = new StringWriter();
var directStderr = new StringWriter();
var directCode = await SmbEnumerator.ExecuteTargetsAsync([], directCsv, directDir, "runtest",
    "tester", 1000, 10, null, null, null, directStdout, directStderr);
Check(directCode == AssessmentController.ExitOk && File.Exists(directCsv) &&
      File.ReadLines(directCsv).Count() == 1 &&
      File.Exists(Path.Combine(directDir, "audit.jsonl")),
      "direct SMB target enumeration writes report and audit");

Console.WriteLine($"\n{passed} passed, {failed} failed");
return failed == 0 ? 0 : 1;

static string FindFixturesRoot()
{
    var dir = new DirectoryInfo(AppContext.BaseDirectory);
    while (dir is not null)
    {
        var candidate = Path.Combine(dir.FullName, "fixtures");
        if (Directory.Exists(candidate)) return candidate;
        dir = dir.Parent;
    }
    throw new DirectoryNotFoundException("fixtures directory not found.");
}

static string UniqueTempDir()
{
    var path = Path.Combine(Path.GetTempPath(), "domainscope-test-" + Guid.NewGuid().ToString("N")[..8]);
    Directory.CreateDirectory(path);
    return path;
}
