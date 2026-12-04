using System;
using System.Linq;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;
using PCCheck.Engine;

namespace PCCheck
{
    /// <summary>
    /// The window. The UI is a local HTML page (built into the .exe) shown with Microsoft Edge WebView2.
    /// The page can't load anything from the internet (see the Content-Security-Policy in index.html
    /// and the navigation blocking below).
    /// </summary>
    public sealed class MainForm : Form
    {
        readonly WebView2 web;
        readonly string webDataDir = Path.Combine(Path.GetTempPath(), "Lucid.WebView2");
        bool allowNavigation;
        Scanner scanner;
        Report report;
        bool scanning;
        ProgressUpdate latestRunning;
        readonly ConcurrentQueue<ProgressUpdate> finishedAreas = new ConcurrentQueue<ProgressUpdate>();
        readonly Timer progressTimer;

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        public MainForm()
        {
            Text = "Lucid";
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ClientSize = new Size(1080, 760);
            MinimumSize = new Size(900, 640);
            BackColor = Color.FromArgb(0x05, 0x06, 0x08);   // the UI is always black

            web = new WebView2 { Dock = DockStyle.Fill, DefaultBackgroundColor = BackColor };
            Controls.Add(web);

            // Progress messages are batched so the UI stays smooth even when the scanner reports very often.
            progressTimer = new Timer { Interval = 60 };
            progressTimer.Tick += (s, e) => FlushProgress();

            Load += async (s, e) => await InitializeWebViewAsync();
            HandleCreated += (s, e) => SetTitleBarDark(true);
            FormClosing += (s, e) => { if (scanner != null) scanner.Cancel(); };
        }

        async Task InitializeWebViewAsync()
        {
            try
            {
                // Ignore outside settings that change how WebView2 starts (extra browser switches would let another
                // program attach to the page and change what it shows). An empty value also blocks the registry versions.
                foreach (var name in new[] { "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
                                             "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "WEBVIEW2_USER_DATA_FOLDER" })
                    SetEnvironmentVariableW(name, "");
                SetEnvironmentVariableW("WEBVIEW2_RELEASE_CHANNEL_PREFERENCE", "0");
                WebViewLoader.Prepare();   // Microsoft's loader, built into Lucid.exe so it ships as one file
                var env = await CoreWebView2Environment.CreateAsync(null, webDataDir);
                await web.EnsureCoreWebView2Async(env);
            }
            catch (WebView2RuntimeNotFoundException)
            {
                MessageBox.Show(this,
                    "This app needs Microsoft Edge WebView2, which comes with Windows 10 and 11.\n\n" +
                    "Install the \"Evergreen Runtime\" from Microsoft's website (search for \"WebView2 Runtime\"), then open this app again.",
                    "Lucid", MessageBoxButtons.OK, MessageBoxIcon.Information);
                Close();
                return;
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "The window couldn't start: " + ex.Message, "Lucid", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Close();
                return;
            }

            var core = web.CoreWebView2;
            var settings = core.Settings;
            settings.AreDevToolsEnabled = false;
            settings.AreBrowserAcceleratorKeysEnabled = false;
            settings.IsStatusBarEnabled = false;
            settings.IsZoomControlEnabled = false;
            settings.IsBuiltInErrorPageEnabled = false;
            settings.AreHostObjectsAllowed = false;
            settings.IsWebMessageEnabled = true;

            // The page may never navigate anywhere or open new windows.
            core.NewWindowRequested += (s, e) => e.Handled = true;
            core.NavigationStarting += (s, e) =>
            {
                if (allowNavigation) { allowNavigation = false; return; }
                e.Cancel = true;
            };
            core.WebMessageReceived += OnWebMessage;
            core.ProcessFailed += (s, e) =>
            {
                // The page's browser process crashed: reload it, and show the report again if there is one.
                BeginInvokeSafe(() => { try { allowNavigation = true; core.NavigateToString(SignatureSet.ReadResource("index.html")); } catch { } });
            };
            core.NavigationCompleted += (s, e) =>
            {
                Post(new Dictionary<string, object> { { "type", "version" }, { "version", Application.ProductVersion }, { "sha256", OwnFingerprint() } });
                if (report != null) Post(new Dictionary<string, object> { { "type", "done" }, { "report", ReportWriter.ToUi(report) } });
            };

            allowNavigation = true;
            core.NavigateToString(SignatureSet.ReadResource("index.html"));
        }

        void OnWebMessage(object sender, CoreWebView2WebMessageReceivedEventArgs e)
        {
            Dictionary<string, object> msg;
            try { msg = Json.Object(Json.Parse(e.WebMessageAsJson)); }
            catch { return; }
            string type = Json.Str(msg, "type");

            switch (type)
            {
                case "start":
                    // Every check runs at full depth on every drive (a weaker scan can't be chosen), at low priority so games stay smooth.
                    if (!scanning && report == null) StartScan(Json.Str(msg, "who"), Json.Str(msg, "code"), new ScanOptions { LowCpu = true });
                    break;
                case "save":
                    if (report == null) return;
                    try { Post(new Dictionary<string, object> { { "type", "saved" }, { "path", ReportWriter.SaveToDesktop(report) } }); }
                    catch (Exception ex) { PostError("Couldn't save the report: " + ex.Message); }
                    break;
                case "copy":
                    if (report == null) return;
                    try
                    {
                        Clipboard.SetText(ReportWriter.BuildDiscordText(report));
                        Post(new Dictionary<string, object> { { "type", "copied" } });
                    }
                    catch (Exception ex) { PostError("Couldn't copy: " + ex.Message); }
                    break;
                case "copyPlace":
                    {
                        // Only a Roblox place ID (digits) is accepted; the app turns it into the game's link.
                        string id = Json.Str(msg, "placeId") ?? "";
                        if (id.Length == 0 || id.Length > 20 || !id.All(char.IsDigit)) return;
                        try
                        {
                            Clipboard.SetText("https://www.roblox.com/games/" + id);
                            Post(new Dictionary<string, object> { { "type", "copiedPlace" }, { "placeId", id } });
                        }
                        catch (Exception ex) { PostError("Couldn't copy: " + ex.Message); }
                    }
                    break;
                case "copySite":
                    // Lucid never goes online. It only copies the website's address so the player can check for a newer version in their browser.
                    try
                    {
                        Clipboard.SetText("https://lucid-ac.github.io/#update");
                        Post(new Dictionary<string, object> { { "type", "copiedSite" } });
                    }
                    catch (Exception ex) { PostError("Couldn't copy: " + ex.Message); }
                    break;
                case "close":
                    Close();
                    break;
            }
        }

        void StartScan(string who, string code, ScanOptions options)
        {
            SignatureSet signatures;
            try { signatures = SignatureSet.LoadEmbedded(); }
            catch (Exception ex) { PostFailed("The cheat list couldn't load: " + ex.Message); return; }
            scanning = true;
            progressTimer.Start();

            scanner = new Scanner(signatures, options, p =>
            {
                if (p.State == "running") { lock (finishedAreas) latestRunning = p; }
                else
                {
                    // An area finishing is never dropped, and is shown right away.
                    finishedAreas.Enqueue(p);
                    BeginInvokeSafe(() => { FlushProgress(); });
                }
            });

            Task.Run(() => scanner.Run(who, code)).ContinueWith(t =>
            {
                BeginInvokeSafe(() =>
                {
                    progressTimer.Stop();
                    FlushProgress();
                    scanning = false;
                    if (t.IsFaulted || t.Result == null)
                    {
                        scanner = null;
                        PostFailed("The check stopped unexpectedly" + (t.IsFaulted ? ": " + t.Exception.GetBaseException().Message : "") + ". Press Try again.");
                        return;
                    }
                    report = t.Result;
                    Post(new Dictionary<string, object> { { "type", "done" }, { "report", ReportWriter.ToUi(report) } });
                });
            });
        }

        void FlushProgress()
        {
            ProgressUpdate done;
            while (finishedAreas.TryDequeue(out done)) PostProgress(done);
            ProgressUpdate running;
            lock (finishedAreas) { running = latestRunning; latestRunning = null; }
            if (running != null) PostProgress(running);
        }

        void PostProgress(ProgressUpdate p)
        {
            Post(new Dictionary<string, object>
            {
                { "type", "progress" }, { "area", p.Area }, { "state", p.State }, { "detail", p.Detail }, { "percent", p.Percent }
            });
        }

        void BeginInvokeSafe(Action a)
        {
            try { if (!IsDisposed && IsHandleCreated) BeginInvoke(a); }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        }

        void Post(Dictionary<string, object> message)
        {
            if (web.CoreWebView2 == null) return;
            web.CoreWebView2.PostWebMessageAsJson(Json.Serialize(message));
        }

        /// <summary>The check couldn't run or finish: the page goes back to the start screen with this message, ready to try again.</summary>
        void PostFailed(string text)
        {
            scanning = false;
            try { progressTimer.Stop(); } catch { }
            Post(new Dictionary<string, object> { { "type", "failed" }, { "message", text } });
        }

        void PostError(string text)
        {
            Post(new Dictionary<string, object> { { "type", "error" }, { "message", text } });
        }

        /// <summary>SHA-256 of this .exe, shown on the welcome screen and in every report.</summary>
        static string OwnFingerprint()
        {
            try
            {
                using (var sha = System.Security.Cryptography.SHA256.Create())
                using (var fs = new FileStream(Application.ExecutablePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            }
            catch { return null; }
        }


        void SetTitleBarDark(bool dark)
        {
            try
            {
                int value = dark ? 1 : 0;
                if (DwmSetWindowAttribute(Handle, 20, ref value, sizeof(int)) != 0)
                    DwmSetWindowAttribute(Handle, 19, ref value, sizeof(int));
            }
            catch { }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            progressTimer.Dispose();
            web.Dispose();
            base.OnFormClosed(e);
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern bool SetEnvironmentVariableW(string name, string value);
    }
}
