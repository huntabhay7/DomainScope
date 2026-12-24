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
    if (command == "smb-enum")
    {
        return await RunSmbEnum(args[1..], stdout, stderr);
    }
    if (command == "auto")
    {
        return await RunAuto(args[1..], stdout, stderr);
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

static async Task<int> RunSmbEnum(string[] args, TextWriter stdout, TextWriter stderr)
{
    string? manifest = null;
    string? output = null;
    string? username = null;
    string? domain = null;
    string? passwordEnv = null;
    var timeoutMs = 3000;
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
            case "--username" when i + 1 < args.Length:
                username = args[++i];
                break;
            case "--domain" when i + 1 < args.Length:
                domain = args[++i];
                break;
            case "--password-env" when i + 1 < args.Length:
                passwordEnv = args[++i];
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
    if (passwordEnv is not null &&
        (string.IsNullOrWhiteSpace(passwordEnv) || passwordEnv.Contains('=') ||
         passwordEnv.Any(char.IsControl) || string.IsNullOrEmpty(username)))
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }
    if (domain is not null && string.IsNullOrEmpty(username))
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }

    string? password = null;
    if (passwordEnv is not null)
    {
        password = Environment.GetEnvironmentVariable(passwordEnv);
        if (password is null)
        {
            stderr.WriteLine("--password-env refers to an environment variable that is not set.");
            return AssessmentController.ExitUsage;
        }
    }

    if (!string.IsNullOrEmpty(username) && string.IsNullOrEmpty(domain) && username.Contains('\\'))
    {
        var parts = username.Split('\\', 2);
        if (parts[0].Length == 0 || parts[1].Length == 0)
        {
            PrintUsage(stderr);
            return AssessmentController.ExitUsage;
        }
        domain = parts[0];
        username = parts[1];
    }

    return await SmbEnumerator.ExecuteAsync(manifest, output, timeoutMs, maxHosts,
        domain, username, password, stdout, stderr);
}

static async Task<int> RunAuto(string[] args, TextWriter stdout, TextWriter stderr)
{
    string? output = null;
    string? username = null;
    string? domain = null;
    string? passwordEnv = null;
    var cidrs = new List<string>();
    var includeSubnet = true;
    var assumeYes = false;
    var timeoutMs = 3000;
    var maxHosts = 512;

    for (var i = 0; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--output" when i + 1 < args.Length:
                output = args[++i];
                break;
            case "--username" when i + 1 < args.Length:
                username = args[++i];
                break;
            case "--domain" when i + 1 < args.Length:
                domain = args[++i];
                break;
            case "--password-env" when i + 1 < args.Length:
                passwordEnv = args[++i];
                break;
            case "--cidr" when i + 1 < args.Length:
                cidrs.Add(args[++i]);
                break;
            case "--no-subnet":
                includeSubnet = false;
                break;
            case "--yes":
                assumeYes = true;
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

    if (string.IsNullOrWhiteSpace(output))
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }
    if (!string.IsNullOrEmpty(username) && domain is null && username.Contains('\\'))
    {
        var parts = username.Split('\\', 2);
        if (parts[0].Length == 0 || parts[1].Length == 0)
        {
            PrintUsage(stderr);
            return AssessmentController.ExitUsage;
        }
        domain = parts[0];
        username = parts[1];
    }
    if (passwordEnv is not null &&
        (string.IsNullOrWhiteSpace(passwordEnv) || passwordEnv.Contains('=') ||
         passwordEnv.Any(char.IsControl) || string.IsNullOrEmpty(username)))
    {
        PrintUsage(stderr);
        return AssessmentController.ExitUsage;
    }

    string? password = null;
    if (passwordEnv is not null)
    {
        password = Environment.GetEnvironmentVariable(passwordEnv);
        if (password is null)
        {
            stderr.WriteLine("--password-env refers to an environment variable that is not set.");
            return AssessmentController.ExitUsage;
        }
    }

    return await AutoRecon.ExecuteAsync(output, domain, username, password, cidrs,
        includeSubnet, assumeYes, timeoutMs, maxHosts, stdout, stderr);
}

static void PrintUsage(TextWriter writer)
{
    writer.WriteLine("Usage:");
    writer.WriteLine("  domainscope --version");
    writer.WriteLine("  domainscope auto      --output <dir> [--domain <name>] [--username <name>]");
    writer.WriteLine("      [--password-env <var>] [--cidr <ipv4-cidr>]... [--no-subnet] [--yes]");
    writer.WriteLine("      [--timeout-ms 100..30000] [--max-hosts 1..4096]");
    writer.WriteLine("  domainscope validate --manifest <path>");
    writer.WriteLine("  domainscope assess   --manifest <path> --output <dir>");
    writer.WriteLine("  domainscope smb-probe --manifest <path> --output <csv> " +
                       "[--timeout-ms 100..5000] [--max-hosts 1..4096]");
    writer.WriteLine("  domainscope smb-enum  --manifest <path> --output <csv> " +
                       "[--timeout-ms 100..30000] [--max-hosts 1..4096]");
    writer.WriteLine("      [--domain <name>] [--username <name>] [--password-env <var>]");
}
