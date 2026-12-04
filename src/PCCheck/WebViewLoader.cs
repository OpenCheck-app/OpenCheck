using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Web.WebView2.Core;

namespace PCCheck
{
    /// <summary>
    /// Lucid ships as one .exe. The window uses Microsoft Edge WebView2, which needs Microsoft's small, signed
    /// WebView2Loader.dll. That file is built into Lucid.exe and saved once, unchanged, to
    /// %LocalAppData%\Lucid\webview2-[fingerprint]\WebView2Loader.dll, then checked against its fingerprint before it's used.
    /// This is the only file Lucid writes apart from the report the player chooses to save. It never touches anything else.
    /// </summary>
    public static class WebViewLoader
    {
        const string ResourceName = "WebView2Loader.dll";
        static string expectedSha;

        /// <summary>Where the loader was placed, or null when Lucid runs with the file next to it (a development build).</summary>
        public static string LoadedPath { get; private set; }

        public static void Prepare()
        {
            byte[] dll = ReadResource();
            if (dll == null) return;   // the loader sits next to the .exe instead

            expectedSha = Sha256(dll);
            string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string dir = Path.Combine(root, "Lucid", "webview2-" + expectedSha.Substring(0, 16));
            string path = Path.Combine(dir, ResourceName);

            if (!File.Exists(path) || Sha256(File.ReadAllBytes(path)) != expectedSha)
            {
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(path, dll);
                if (Sha256(File.ReadAllBytes(path)) != expectedSha)
                    throw new IOException("The WebView2 loader couldn't be saved correctly.");
            }
            LoadedPath = path;
            CoreWebView2Environment.SetLoaderDllFolderPath(dir);
        }

        /// <summary>True only for Lucid's own copy of the loader, with the exact contents built into Lucid.exe.</summary>
        public static bool IsOurLoader(string modulePath)
        {
            if (string.IsNullOrEmpty(modulePath) || LoadedPath == null || expectedSha == null) return false;
            if (!string.Equals(Path.GetFullPath(modulePath), Path.GetFullPath(LoadedPath), StringComparison.OrdinalIgnoreCase)) return false;
            try { return Sha256(File.ReadAllBytes(modulePath)) == expectedSha; }
            catch { return false; }
        }

        static byte[] ReadResource()
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName))
            {
                if (s == null) return null;
                var buffer = new byte[s.Length];
                int read = 0;
                while (read < buffer.Length)
                {
                    int n = s.Read(buffer, read, buffer.Length - read);
                    if (n <= 0) break;
                    read += n;
                }
                return buffer;
            }
        }

        static string Sha256(byte[] data)
        {
            using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
        }
    }
}
