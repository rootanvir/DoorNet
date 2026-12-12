using System.Security.Cryptography.X509Certificates;
using Titanium.Web.Proxy;

namespace DoorNet.Capture;

/// <summary>State of DoorNet's local interception certificate.</summary>
public sealed record CertificateTrustInfo(
    bool Exists,
    bool Trusted,
    string? Thumbprint,
    DateTime? ExpiresAt,
    string PfxPath);

/// <summary>
/// Installs, checks and removes the local root certificate used to decrypt HTTPS. This works
/// without starting the proxy, so the certificate can be managed from Settings.
/// </summary>
public static class InterceptionCertificate
{
    private const string SubjectName = "DoorNet HTTPS Inspector";

    private static readonly string DefaultPfxPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Titanium.Web.Proxy",
        "rootCert.pfx");

    public static string PfxPath => DefaultPfxPath;

    public static CertificateTrustInfo GetInfo()
    {
        X509Certificate2? certificate = null;
        try
        {
            using var proxy = new ProxyServer();
            certificate = proxy.CertificateManager.LoadRootCertificate();
            if (certificate is null)
                return new CertificateTrustInfo(false, false, null, null, DefaultPfxPath);

            return new CertificateTrustInfo(
                true,
                CertificateStore.IsTrusted(certificate.Thumbprint),
                certificate.Thumbprint,
                certificate.NotAfter,
                DefaultPfxPath);
        }
        catch (Exception)
        {
            return new CertificateTrustInfo(false, false, null, null, DefaultPfxPath);
        }
        finally
        {
            certificate?.Dispose();
        }
    }

    /// <summary>
    /// Creates the root certificate when needed and trusts it in the current user's store.
    /// Uses the same persisted PFX as HTTPS capture, so browsers keep seeing one identity.
    /// </summary>
    public static CertificateTrustInfo Install()
    {
        using var proxy = new ProxyServer();
        proxy.CertificateManager.RootCertificateName = SubjectName;
        proxy.CertificateManager.EnsureRootCertificate(
            userTrustRootCertificate: true,
            machineTrustRootCertificate: false);

        var thumbprint = proxy.CertificateManager.RootCertificate?.Thumbprint;
        if (!string.IsNullOrWhiteSpace(thumbprint))
            FirefoxTrust.MarkCertificateInstalled(thumbprint);

        return GetInfo();
    }

    /// <summary>Removes the interception certificate from the trusted stores.</summary>
    public static CertificateTrustInfo Remove()
    {
        var info = GetInfo();
        if (!string.IsNullOrWhiteSpace(info.Thumbprint))
        {
            CertificateStore.RemoveRoot(info.Thumbprint);
            FirefoxTrust.MarkCertificateRemoved();
        }

        return GetInfo();
    }

    /// <summary>
    /// Full reset: removes DoorNet certificate entries from the user and machine stores even
    /// when the local PFX is missing. The PFX is kept on disk because Titanium's default path
    /// may be shared with other tools; the caller also removes the Firefox trust preference.
    /// </summary>
    public static string Reset()
    {
        var info = GetInfo();

        if (!string.IsNullOrWhiteSpace(info.Thumbprint))
            CertificateStore.RemoveRoot(info.Thumbprint);

        CertificateStore.RemoveBySubject(SubjectName);

        FirefoxTrust.MarkCertificateRemoved();

        var remaining = CertificateStore.CountBySubject(SubjectName);

        return remaining == 0
            ? "Removed the DoorNet root certificate from the certificate stores."
            : $"Still found {remaining} DoorNet certificate entry/entries; remove them in certmgr.msc if needed.";
    }
}
