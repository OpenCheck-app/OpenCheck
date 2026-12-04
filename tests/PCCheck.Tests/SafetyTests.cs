using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace PCCheck.Tests
{
    /// <summary>
    /// These tests read the app's own source code and fail the build if anything that could
    /// delete, change, upload or run other programs is ever added. They back up the promises on the first screen.
    /// </summary>
    public class SafetyTests
    {
        static string[] SourceFiles()
        {
            return Directory.GetFiles(Path.Combine(Repo.Root, "src", "PCCheck"), "*.cs", SearchOption.AllDirectories)
                .Where(p => p.IndexOf(@"\obj\", StringComparison.OrdinalIgnoreCase) < 0 && p.IndexOf(@"\bin\", StringComparison.OrdinalIgnoreCase) < 0)
                .ToArray();
        }

        static void AssertNotUsed(string pattern, string why, params string[] allowedFiles)
        {
            var rx = new Regex(pattern);
            foreach (var file in SourceFiles())
            {
                if (allowedFiles.Contains(Path.GetFileName(file))) continue;
                string[] lines = File.ReadAllLines(file);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.StartsWith("//") || line.StartsWith("///")) continue;
                    Assert.False(rx.IsMatch(line), Path.GetFileName(file) + " line " + (i + 1) + ": " + why + "\n" + line);
                }
            }
        }

        [Fact] public void Never_deletes_or_moves_files() { AssertNotUsed(@"\b(File|Directory)\.(Delete|Move|Copy|Replace|SetAttributes|SetLastWriteTime|SetCreationTime)\b|\.Delete\(\)|\.MoveTo\(", "deleting or changing files is not allowed"); }

        [Fact] public void Never_changes_the_registry() { AssertNotUsed(@"\.SetValue\(|CreateSubKey|DeleteSubKey|DeleteValue|OpenSubKey\([^)]*,\s*true", "registry writes are not allowed"); }

        [Fact] public void Never_uses_the_network() { AssertNotUsed(@"HttpClient|WebClient|WebRequest|TcpClient|UdpClient|\bSocket\b|Dns\.|Ping\(|SmtpClient|HttpListener|ClientWebSocket", "network access is not allowed"); }

        [Fact] public void Never_starts_other_programs() { AssertNotUsed(@"Process\.Start|ProcessStartInfo|ShellExecute|WinExec|CreateProcess", "starting programs is not allowed"); }

        [Fact] public void Never_loads_hidden_code() { AssertNotUsed(@"Assembly\.Load|Activator\.CreateInstance|FromBase64String|CSharpCodeProvider|CompileAssembly|ExecuteScriptAsync|AddHostObjectToScript|powershell|cmd\.exe", "loading or running hidden code is not allowed"); }

        [Fact] public void Never_opens_handles_for_writing() { AssertNotUsed(@"GENERIC_WRITE|GENERIC_ALL|WriteFile\(|FSCTL_DELETE|FSCTL_CREATE|FileAccess\.(Write|ReadWrite)|FileMode\.(Create|Append|Truncate|OpenOrCreate)", "write access is not allowed"); }

        [Fact] public void Only_the_report_is_written() { AssertNotUsed(@"File\.(WriteAll|AppendAll)|new StreamWriter|new BinaryWriter|Directory\.CreateDirectory", "only ReportWriter may write (the saved report)", "ReportWriter.cs"); }

        /// <summary>
        /// Lucid.exe carries no other program inside it, and the only outside code it loads is the installed WebView2
        /// Runtime, found through Microsoft's registry entry and checked to be signed by Microsoft first.
        /// </summary>
        [Fact]
        public void Only_Microsofts_installed_WebView2_is_loaded()
        {
            string csproj = File.ReadAllText(Path.Combine(Repo.Root, "src", "PCCheck", "PCCheck.csproj"));
            Assert.DoesNotMatch(@"EmbeddedResource[^>]*\.(dll|exe|sys)", csproj);
            AssertNotUsed(@"LoadLibrary|GetProcAddress", "only EdgeView may load the WebView2 Runtime", "EdgeView.cs");
            AssertNotUsed(@"GetProcAddress|GetDelegateForFunctionPointer", "no code calls functions by address");
            string code = File.ReadAllText(Path.Combine(Repo.Root, "src", "PCCheck", "EdgeView.cs"));
            Assert.Single(Regex.Matches(code, @"LoadLibraryExW\(dll").Cast<Match>());
            Assert.Contains("IsSignedByMicrosoft(dll)) return dll;", code);
            Assert.Contains("\"EmbeddedBrowserWebView.dll\"", code);
        }

        [Fact]
        public void Ui_cannot_reach_the_internet()
        {
            string html = File.ReadAllText(Path.Combine(Repo.Root, "src", "PCCheck", "ui", "index.html"));
            Assert.Contains("connect-src 'none'", html);
            Assert.DoesNotMatch(@"https?://", html);
            Assert.DoesNotMatch(@"\bfetch\(|XMLHttpRequest|WebSocket|\beval\(|new Function\(|\.innerHTML\s*=\s*[a-z]", html);
        }

        [Fact]
        public void Signature_list_is_built_into_the_exe()
        {
            string csproj = File.ReadAllText(Path.Combine(Repo.Root, "src", "PCCheck", "PCCheck.csproj"));
            Assert.Contains("EmbeddedResource Include=\"signatures.json\"", csproj);
            Assert.Contains("EmbeddedResource Include=\"ui\\index.html\"", csproj);
        }

        /// <summary>
        /// Antivirus heuristics read the text inside a program file. Detection rules that describe malware commands
        /// (wiping logs, disabling antivirus, download-and-run) are kept ROT13-encoded in the app, so the shipped file never
        /// contains them as plain text. v1.0.6 got a false positive when some slipped in; this keeps it from happening again.
        /// </summary>
        [Fact]
        public void Shipped_files_contain_no_malware_like_text()
        {
            string[] words = { "vssadmin", "deletejournal", "wevtutil", "DisableRealtimeMonitoring", "TamperProtection", "Set-MpPreference", "Add-MpPreference",
                               "Invoke-Expression", "DownloadString", "irm | iex", "DnsGetCacheDataTable", "dnsapi", "mimikatz", "lsasscleaner" };
            var files = SourceFiles().ToList();
            files.Add(Path.Combine(Repo.Root, "src", "PCCheck", "signatures.json"));
            files.Add(Path.Combine(Repo.Root, "src", "PCCheck", "ui", "index.html"));
            foreach (var file in files)
            {
                string[] lines = File.ReadAllLines(file);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.StartsWith("//")) continue;   // comments are not compiled into the program
                    foreach (var w in words)
                        Assert.False(line.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0,
                            Path.GetFileName(file) + " line " + (i + 1) + " has \"" + w + "\" as plain text. Encode detection patterns with ROT13 (see TraceParsers.Decode).");
                }
            }
        }
    }
}
