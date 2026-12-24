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
