using DomainScope.Core;

return await Run(args, Console.Out, Console.Error);

static async Task<int> Run(string[] args, TextWriter stdout, TextWriter stderr)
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
    if (command == "smb-probe")
    {
        return await RunSmbProbe(args[1..], stdout, stderr);
    }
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

static async Task<int> RunSmbProbe(string[] args, TextWriter stdout, TextWriter stderr)
{
    string? manifest = null;
    string? output = null;
    var timeoutMs = 750;
    var maxHosts = 512;

    for (var i = 0; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--manifest" when i + 1 < args.Length:
                manifest = args[++i];
                break;
            case "--output" when i + 1 < args.Length:
                output = args[++i];
                break;
            case "--timeout-ms" when i + 1 < args.Length:
                if (!int.TryParse(args[++i], System.Globalization.NumberStyles.None,
                        System.Globalization.CultureInfo.InvariantCulture, out timeoutMs))
                {
                    PrintUsage(stderr);
                    return AssessmentController.ExitUsage;
                }
                break;
            case "--max-hosts" when i + 1 < args.Length:
                if (!int.TryParse(args[++i], System.Globalization.NumberStyles.None,
                        System.Globalization.CultureInfo.InvariantCulture, out maxHosts))
                {
                    PrintUsage(stderr);
                    return AssessmentController.ExitUsage;
                }
                break;
            default:
                PrintUsage(stderr);
                return AssessmentController.ExitUsage;
        }
    }

    if (string.IsNullOrWhiteSpace(manifest) || string.IsNullOrWhiteSpace(output))
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }

    return await SmbProbe.ExecuteAsync(manifest, output, timeoutMs, maxHosts, stdout, stderr);
}

static void PrintUsage(TextWriter writer)
{
    writer.WriteLine("Usage:");
    writer.WriteLine("  domainscope --version");
    writer.WriteLine("  domainscope validate --manifest <path>");
    writer.WriteLine("  domainscope assess   --manifest <path> --output <dir>");
    writer.WriteLine("  domainscope smb-probe --manifest <path> --output <csv> " +
                       "[--timeout-ms 100..5000] [--max-hosts 1..4096]");
}
