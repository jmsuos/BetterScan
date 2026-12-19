using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace BetterScan.Core;

/// <summary>
/// Handtekening op het mirror-manifest. Het manifest bevat de SHA256 van elk mirrorbestand,
/// dus een geldige handtekening op het manifest dekt de hele mirror. Zonder geldige
/// handtekening weigert de client de mirror, ook als iemand de GitHub Release overneemt.
///
/// ECDSA P-256 met SHA-256 (ingebouwd in .NET, geen extra pakket). De handtekening staat
/// base64-gecodeerd in manifest.json.sig, in IEEE P1363-vorm (64 bytes).
/// De vertrouwde publieke sleutels zitten in mirror-signing-keys.pem, ingebakken in de app.
/// Meerdere sleutels mogen, zodat een nieuwe sleutel kan worden ingevoerd voordat de oude vervalt.
/// </summary>
public static class MirrorSignature
{
    public const string SignatureSuffix = ".sig";
    public const string SigningKeyEnv = "MIRROR_SIGNING_KEY";

    // Domeinscheiding: een handtekening voor iets anders is nooit een geldige manifest-handtekening
    private static readonly byte[] Context = Encoding.ASCII.GetBytes("BetterScan-mirror-manifest-v1\n");

    private static readonly Lazy<string[]> BuiltInKeys = new(LoadBuiltInKeys);

    /// <summary>De publieke sleutels die in de app zijn ingebakken.</summary>
    public static IReadOnlyList<string> TrustedKeys => BuiltInKeys.Value;

    public static string Sign(byte[] manifest, string privateKeyPem)
    {
        using var ec = ECDsa.Create();
        ec.ImportFromPem(privateKeyPem);
        if (ec.KeySize != 256) throw new CryptographicException("De mirror-sleutel moet een ECDSA P-256-sleutel zijn.");
        return Convert.ToBase64String(ec.SignData(WithContext(manifest), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    /// <summary>True als de handtekening klopt voor een van de ingebakken sleutels of <paramref name="extraKeyPem"/>.</summary>
    public static bool Verify(byte[] manifest, string? signatureBase64, string? extraKeyPem = null)
    {
        if (string.IsNullOrWhiteSpace(signatureBase64)) return false;
        byte[] sig;
        try
        {
            sig = Convert.FromBase64String(signatureBase64.Trim());
        }
        catch (FormatException)
        {
            return false;
        }
        if (sig.Length != 64) return false;

        var data = WithContext(manifest);
        var keys = string.IsNullOrWhiteSpace(extraKeyPem) ? TrustedKeys : TrustedKeys.Append(extraKeyPem);
        foreach (var pem in keys)
        {
            try
            {
                using var ec = ECDsa.Create();
                ec.ImportFromPem(pem);
                if (ec.KeySize == 256 && ec.VerifyData(data, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                    return true;
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                // Onleesbare sleutel: overslaan
            }
        }
        return false;
    }

    /// <summary>Maakt een nieuw sleutelpaar: (privé PKCS#8-PEM, publieke PEM).</summary>
    public static (string PrivatePem, string PublicPem) GenerateKey()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (ec.ExportPkcs8PrivateKeyPem(), ec.ExportSubjectPublicKeyInfoPem());
    }

    public static string PublicKeyOf(string privateKeyPem)
    {
        using var ec = ECDsa.Create();
        ec.ImportFromPem(privateKeyPem);
        return ec.ExportSubjectPublicKeyInfoPem();
    }

    private static byte[] WithContext(byte[] manifest)
    {
        var data = new byte[Context.Length + manifest.Length];
        Context.CopyTo(data, 0);
        manifest.CopyTo(data, Context.Length);
        return data;
    }

    private static string[] LoadBuiltInKeys()
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("mirror-signing-keys.pem");
        if (s == null) return Array.Empty<string>();
        var text = new StreamReader(s).ReadToEnd();
        const string begin = "-----BEGIN PUBLIC KEY-----", end = "-----END PUBLIC KEY-----";
        var keys = new List<string>();
        for (var i = text.IndexOf(begin, StringComparison.Ordinal); i >= 0; i = text.IndexOf(begin, i + 1, StringComparison.Ordinal))
        {
            var j = text.IndexOf(end, i, StringComparison.Ordinal);
            if (j < 0) break;
            keys.Add(text[i..(j + end.Length)]);
        }
        return keys.ToArray();
    }
}
