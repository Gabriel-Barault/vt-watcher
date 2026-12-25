using System.Security.Cryptography;
using System.Text;

// Backup key for signing updates.
//   create <file>    makes a new key, saves it password-protected, prints its public half for UpdateChecker.PublicKeys
//   restore <file>   on a new PC: makes the key available to installer/build.ps1 for this Windows account
// The password is typed into a window and never printed. VTW_KEY_PASSWORD replaces the window in tests.
// VTW_KEY_STORE replaces the restore location in tests.
internal static class Program
{
    private static string Store => Environment.GetEnvironmentVariable("VTW_KEY_STORE")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VTWatcherSigning", "key.bin");

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 2 || args[0] is not ("create" or "restore")) { Console.WriteLine("create <file> | restore <file>"); return 2; }
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        bool create = args[0] == "create";
        var file = args[1];
        if (create && File.Exists(file)) { Console.WriteLine("REFUSED: the file already exists"); return 1; }

        var password = Environment.GetEnvironmentVariable("VTW_KEY_PASSWORD") ?? Ask(create, file);
        if (password == null) { Console.WriteLine("CANCELLED"); return 1; }

        if (create)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            File.WriteAllText(file, key.ExportEncryptedPkcs8PrivateKeyPem(password,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000)));
        }

        using var loaded = ECDsa.Create();
        try { loaded.ImportFromEncryptedPem(File.ReadAllText(file), password); }   // after create: proves the saved file opens
        catch (CryptographicException) { Console.WriteLine("FAILED: wrong password or damaged file"); return 1; }
        var p = loaded.ExportParameters(true);

        if (!create)
        {
            // CNG "ECS2" private key blob, which Windows PowerShell can import; encrypted for this Windows account.
            var blob = "ECS2"u8.ToArray().Concat(BitConverter.GetBytes(32)).Concat(p.Q.X!).Concat(p.Q.Y!).Concat(p.D!).ToArray();
            Directory.CreateDirectory(Path.GetDirectoryName(Store)!);
            File.WriteAllBytes(Store, ProtectedData.Protect(blob, null, DataProtectionScope.CurrentUser));
        }
        Console.WriteLine("PUBLIC " + Convert.ToBase64String(p.Q.X!.Concat(p.Q.Y!).ToArray()));
        Console.WriteLine("TESTSIG " + Convert.ToBase64String(loaded.SignData(Encoding.UTF8.GetBytes("vt-watcher|test"), HashAlgorithmName.SHA256)));
        return 0;
    }

    private static string? Ask(bool create, string file)
    {
        using var form = new Form
        {
            Text = "VT Watcher - update signing key", StartPosition = FormStartPosition.CenterScreen, TopMost = true, AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false,
            Font = new Font("Segoe UI", 10F), AutoScaleMode = AutoScaleMode.Dpi, AutoScaleDimensions = new SizeF(96, 96)
        };
        var stack = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, Padding = new Padding(20) };
        Label Line(string t) => new() { Text = t, AutoSize = true, MaximumSize = new Size(460, 0), Margin = new Padding(0, 0, 0, 8) };
        TextBox Box() => new() { UseSystemPasswordChar = true, Width = 460, Margin = new Padding(0, 0, 0, 12) };
        var first = Box(); var second = Box(); var problem = Line(" "); problem.ForeColor = Color.Firebrick;
        stack.Controls.Add(Line(create
            ? "Choose a password for the backup key (at least 12 characters). Save it in your password manager: without it the backup is useless."
            : "Enter the password of the backup key."));
        stack.Controls.Add(Line("File: " + file));
        stack.Controls.Add(Line("Password")); stack.Controls.Add(first);
        if (create) { stack.Controls.Add(Line("Repeat password")); stack.Controls.Add(second); }
        stack.Controls.Add(problem);
        var ok = new Button { Text = create ? "Create backup key" : "Restore key", AutoSize = true };
        ok.Click += (s, e) =>
        {
            if (create && first.Text.Length < 12) problem.Text = "Use at least 12 characters.";
            else if (create && first.Text != second.Text) problem.Text = "The two passwords are different.";
            else form.DialogResult = DialogResult.OK;
        };
        stack.Controls.Add(ok);
        form.Controls.Add(stack);
        form.AcceptButton = ok;
        form.Shown += (s, e) => { form.Activate(); first.Focus(); };
        return form.ShowDialog() == DialogResult.OK ? first.Text : null;
    }
}
