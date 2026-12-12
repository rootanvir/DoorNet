using System.Security.Cryptography.X509Certificates;

namespace DoorNet.Capture;

/// <summary>
/// Reads and edits the Windows trusted-root stores. Root removal is silent for the current
/// user; the callers decide when trust should be added or removed.
/// </summary>
public static class CertificateStore
{
    public static bool IsTrusted(string? thumbprint)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
            return false;

        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            try
            {
                using var store = new X509Store(StoreName.Root, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                if (store.Certificates
                    .Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false)
                    .Count > 0)
                    return true;
            }
            catch (Exception)
            {
            }
        }

        return false;
    }

    /// <summary>Removes a certificate from the Root and Personal stores, user and machine.</summary>
    public static void RemoveRoot(string? thumbprint)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
            return;

        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            foreach (var name in new[] { StoreName.Root, StoreName.My })
            {
                try
                {
                    using var store = new X509Store(name, location);
                    store.Open(OpenFlags.ReadWrite);
                    var matches = store.Certificates.Find(
                        X509FindType.FindByThumbprint, thumbprint, validOnly: false);
                    foreach (var certificate in matches)
                        store.Remove(certificate);
                    store.Close();
                }
                catch (Exception)
                {
                }
            }
        }
    }

    /// <summary>
    /// Removes every certificate whose subject contains the given text. This catches roots
    /// installed under a different thumbprint or without the local PFX still being present.
    /// </summary>
    public static int RemoveBySubject(string subjectFragment)
    {
        if (string.IsNullOrWhiteSpace(subjectFragment))
            return 0;

        var removed = 0;

        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            foreach (var name in new[] { StoreName.Root, StoreName.My })
            {
                try
                {
                    using var store = new X509Store(name, location);
                    store.Open(OpenFlags.ReadWrite);

                    var matches = store.Certificates
                        .Cast<X509Certificate2>()
                        .Where(certificate => certificate.Subject.Contains(
                            subjectFragment, StringComparison.OrdinalIgnoreCase))
                        .ToList();

                    foreach (var certificate in matches)
                    {
                        store.Remove(certificate);
                        removed++;
                    }

                    store.Close();
                }
                catch (Exception)
                {
                }
            }
        }

        return removed;
    }

    /// <summary>Number of certificates whose subject contains the given text.</summary>
    public static int CountBySubject(string subjectFragment)
    {
        if (string.IsNullOrWhiteSpace(subjectFragment))
            return 0;

        var count = 0;

        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            foreach (var name in new[] { StoreName.Root, StoreName.My })
            {
                try
                {
                    using var store = new X509Store(name, location);
                    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    count += store.Certificates
                        .Cast<X509Certificate2>()
                        .Count(certificate => certificate.Subject.Contains(
                            subjectFragment, StringComparison.OrdinalIgnoreCase));
                }
                catch (Exception)
                {
                }
            }
        }

        return count;
    }
}
