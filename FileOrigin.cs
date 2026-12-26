using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace VTWatcherApp;

public enum SignatureState { Unknown, None, Valid, Invalid }

/// <summary>Who made a file and where it came from, read from the file itself. Nothing is sent anywhere.</summary>
public sealed record FileOrigin(SignatureState Signature, string Publisher, DateTime? PublisherSince, string Site)
{
    private static readonly string[] Signable = { ".exe", ".msi", ".scr", ".ps1", ".vbs", ".js" };

    public static FileOrigin Read(string path)
    {
        var (state, name, since) = Signable.Contains(FileTypes.Ext(path)) ? CheckSignature(path) : (SignatureState.Unknown, "", null);
        return new FileOrigin(state, name, since, ReadSite(path));
    }

    /// <summary>
    /// The site from the mark browsers leave on downloads. Only the host is kept: the full address can hold
    /// private tokens. The page comes first, because the file itself often sits on a storage host nobody knows.
    /// </summary>
    private static string ReadSite(string path)
    {
        try
        {
            string page = "", file = "";
            foreach (var line in File.ReadLines(path + ":Zone.Identifier").Take(20))
            {
                if (line.StartsWith("ReferrerUrl=", StringComparison.OrdinalIgnoreCase)) page = Host(line[12..]);
                else if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase)) file = Host(line[8..]);
            }
            return page.Length == 0 || page == file ? file : file.Length == 0 ? page : $"{page} ({file})";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { return ""; }
    }

    // IdnHost shows look-alike letters as xn--..., so a fake name cannot pass for the real one.
    private static string Host(string url) =>
        Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u) && u.Scheme is "http" or "https" ? u.IdnHost : "";

    // ---------- Authenticode ----------

    private static (SignatureState, string, DateTime?) CheckSignature(string path)
    {
        try
        {
            var first = Verify(path, checkRevoked: true);
            // Offline, Windows cannot ask whether the certificate was withdrawn. That is no proof against the file.
            return first.Code is unchecked((int)0x800B010E) or unchecked((int)0x80092013) or unchecked((int)0x80092012)
                ? Describe(Verify(path, checkRevoked: false)) : Describe(first);
        }
        catch (Exception ex)
        {
            Logger.Log($"Signature check of {path} failed (non-fatal): {ex.Message}");
            return (SignatureState.Unknown, "", null);
        }
    }

    private static (SignatureState, string, DateTime?) Describe((int Code, string Name, DateTime? Since) r) => r.Code switch
    {
        0 when r.Name.Length > 0 => (SignatureState.Valid, r.Name, r.Since),
        0 => (SignatureState.Unknown, "", null),
        // no signature / unknown file format / no provider for it
        unchecked((int)0x800B0100) or unchecked((int)0x800B0003) or unchecked((int)0x800B0001) => (SignatureState.None, "", null),
        _ => (SignatureState.Invalid, r.Name, r.Since)
    };

    private static (int Code, string Name, DateTime? Since) Verify(string path, bool checkRevoked)
    {
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");   // WINTRUST_ACTION_GENERIC_VERIFY_V2
        var file = new WinTrustFile { Size = Marshal.SizeOf<WinTrustFile>(), Path = path };
        var pFile = Marshal.AllocHGlobal(file.Size);
        try
        {
            Marshal.StructureToPtr(file, pFile, false);
            var data = new WinTrustData
            {
                Size = Marshal.SizeOf<WinTrustData>(), UiChoice = 2, Revocation = checkRevoked ? 1 : 0, UnionChoice = 1, File = pFile,
                StateAction = 1, Flags = checkRevoked ? 0x40 : 0x10   // revocation of the chain except the root, or none
            };
            int code = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            string name = ""; DateTime? since = null;
            try
            {
                var provider = WTHelperProvDataFromStateData(data.State);
                var signer = provider == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(provider, 0, false, 0);
                var cert = signer == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(signer, 0);
                var context = cert == IntPtr.Zero ? IntPtr.Zero : Marshal.ReadIntPtr(cert, IntPtr.Size);   // skips cbStruct and its padding
                if (context != IntPtr.Zero)
                {
                    using var x = new X509Certificate2(context);
                    name = x.GetNameInfo(X509NameType.SimpleName, false);
                    since = x.NotBefore;
                }
            }
            finally
            {
                data.StateAction = 2;   // free the state
                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            }
            return (code, name, since);
        }
        finally { Marshal.DestroyStructure<WinTrustFile>(pFile); Marshal.FreeHGlobal(pFile); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFile
    {
        public int Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public IntPtr Handle, KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public int Size;
        public IntPtr PolicyCallback, SipClient;
        public int UiChoice, Revocation, UnionChoice;
        public IntPtr File;
        public int StateAction;
        public IntPtr State, UrlReference;
        public int Flags, UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll")] private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref WinTrustData data);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, int signer, bool counter, int counterIndex);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, int index);
}
