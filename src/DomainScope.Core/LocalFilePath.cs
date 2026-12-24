namespace DomainScope.Core;

internal static class LocalFilePath
{
    // Check ancestors before descendants so file I/O cannot follow a junction or symlink.
    internal static bool IsLocal(string fullPath)
    {
        var root = Path.GetPathRoot(fullPath)!;
        if (OperatingSystem.IsWindows() &&
            (root.Length != 3 || root[1] != ':' ||
             fullPath.AsSpan(root.Length).Contains(':') ||
             new DriveInfo(root).DriveType is not (DriveType.Fixed or DriveType.Removable or
                 DriveType.Ram or DriveType.CDRom)))
        {
            return false;
        }

        var missing = false;
        for (var start = root.Length; start < fullPath.Length;)
        {
            var end = fullPath.IndexOf(Path.DirectorySeparatorChar, start);
            if (end < 0) end = fullPath.Length;
            if (OperatingSystem.IsWindows() && fullPath[end - 1] is ' ' or '.')
            {
                return false;
            }
            if (!missing)
            {
                try
                {
                    if ((File.GetAttributes(fullPath[..end]) & FileAttributes.ReparsePoint) != 0)
                    {
                        return false;
                    }
                }
                catch (FileNotFoundException) { missing = true; }
                catch (DirectoryNotFoundException) { missing = true; }
            }
            start = end + 1;
        }
        return true;
    }
}
