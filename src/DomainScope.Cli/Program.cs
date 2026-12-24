using DomainScope.Core;

return Run(args, Console.Out, Console.Error);

static int Run(string[] args, TextWriter stdout, TextWriter stderr)
{
    if (args.Length == 0)
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }

    if (args.Length == 1 && args[0] == "--version")
    {
        stdout.WriteLine("DomainScope 0.1.0");
        return AssessmentController.ExitOk;
    }

    var command = args[0].ToLowerInvariant();
    if (command is not ("validate" or "assess"))
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }

    string? manifest = null;
    string? output = null;
    for (var i = 1; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--manifest" when i + 1 < args.Length:
                manifest = args[++i];
                break;
            case "--output" when i + 1 < args.Length:
                output = args[++i];
                break;
            default:
                PrintUsage(stderr);
                return AssessmentController.ExitUsage;
        }
    }

    if (string.IsNullOrWhiteSpace(manifest))
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }

    if (command == "assess")
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            PrintUsage(stderr);
            return AssessmentController.ExitUsage;
        }
        return AssessmentController.Execute(manifest, output, stdout, stderr);
    }

    var parsed = ManifestReader.Load(manifest);
    if (!parsed.IsValid)
    {
        foreach (var error in parsed.Errors) stderr.WriteLine(error);
        return AssessmentController.ExitInvalidScope;
    }

    var validated = ScopeValidator.Validate(parsed.Manifest!,
        Path.GetDirectoryName(Path.GetFullPath(manifest))!);
    if (!validated.IsValid)
    {
        foreach (var error in validated.Errors) stderr.WriteLine(error);
        return AssessmentController.ExitInvalidScope;
    }

    var scope = validated.Scope!;
    stdout.WriteLine($"Scope accepted for {scope.AssessmentId}");
    stdout.WriteLine($"Approved domains: {scope.ApprovedDomains.Count}, " +
                     $"CIDR ranges: {scope.CidrRanges.Count}, inputs: {scope.InputFiles.Count}");
    return AssessmentController.ExitOk;
}

static void PrintUsage(TextWriter writer)
{
    writer.WriteLine("Usage:");
    writer.WriteLine("  domainscope --version");
    writer.WriteLine("  domainscope validate --manifest <path>");
    writer.WriteLine("  domainscope assess   --manifest <path> --output <dir>");
}
