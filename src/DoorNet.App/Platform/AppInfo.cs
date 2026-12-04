using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace DoorNet.App.Platform;

/// <summary>Version and Authenticode publisher details for an executable, cached per path.</summary>
public static class AppInfo
{
    private static readonly ConcurrentDictionary<string, string> Cache =
        new(StringComparer.OrdinalIgnoreCase);

    public static string Describe(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return string.Empty;

        return Cache.GetOrAdd(path, Read);
    }

    /// <summary>Cached value only — safe to call from a render/tick path without disk I/O.</summary>
    public static string Cached(string? path) =>
        !string.IsNullOrWhiteSpace(path) && Cache.TryGetValue(path, out var value)
            ? value
            : string.Empty;

    private static string Read(string path)
    {
        try
        {
            if (!File.Exists(path))
                return "file missing";

            var version = FileVersionInfo.GetVersionInfo(path);
            var parts = new List<string>();

            var product = string.IsNullOrWhiteSpace(version.ProductName)
                ? version.FileDescription
                : version.ProductName;

            if (!string.IsNullOrWhiteSpace(product))
                parts.Add(product!);

            if (!string.IsNullOrWhiteSpace(version.FileVersion))
                parts.Add($"v{version.FileVersion}");
            else if (!string.IsNullOrWhiteSpace(version.ProductVersion))
                parts.Add($"v{version.ProductVersion}");

            if (!string.IsNullOrWhiteSpace(version.CompanyName))
                parts.Add(version.CompanyName!);

            parts.Add(Publisher(path));
            return string.Join(" · ", parts);
        }
        catch (Exception)
        {
            return "no file details";
        }
    }

    private static string Publisher(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // No replacement API reads an Authenticode signature from a PE file.
            using var certificate = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            using var full = new X509Certificate2(certificate);
            var name = full.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            return string.IsNullOrWhiteSpace(name) ? "signed" : name;
        }
        catch (Exception)
        {
            return "unsigned";
        }
    }
}
