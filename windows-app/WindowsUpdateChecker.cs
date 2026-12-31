using System.Diagnostics;
using System.Net.Http;
using System.Text.Json;

namespace Custroll.Windows;

public sealed record WindowsUpdateInfo(
    long VersionCode,
    string VersionName,
    string ExeUrl,
    string Notes
);

/// <summary>
/// Built-in Windows auto-updater for Custroll.exe routed via GitHub Releases:
/// - Primary: GitHub Releases CDN windows_version.json (no API rate limit)
/// - Fallback: GitHub Releases REST API (/releases/latest)
/// - Downloads new Custroll.exe from GitHub with live progress and verifies PE ('MZ') header
/// - Safely replaces the running EXE after clean process termination and relaunches Custroll.exe
/// </summary>
public static class WindowsUpdateChecker
{
    private const string UserAgent = "Custroll-Windows-Updater";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(3) };

    public static string GetGitHubVersionJsonUrl(string repo = BridgeConfig.GitHubRepo) =>
        $"https://github.com/{repo}/releases/latest/download/windows_version.json";

    public static string GetGitHubDefaultExeUrl(string repo = BridgeConfig.GitHubRepo) =>
        $"https://github.com/{repo}/releases/latest/download/Custroll.exe";

    public static string GetGitHubLatestApiUrl(string repo = BridgeConfig.GitHubRepo) =>
        $"https://api.github.com/repos/{repo}/releases/latest";

    public static bool IsValidPeHeader(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 2 && bytes[0] == (byte)'M' && bytes[1] == (byte)'Z';

    public static int CompareSemver(string remoteTag, string localVersion)
    {
        static int[] ParseParts(string v)
        {
            var clean = (v ?? "").Trim().TrimStart('v', 'V');
            var tokens = clean.Split(new[] { '.', '-', '+' }, StringSplitOptions.RemoveEmptyEntries);
            var parts = new int[3];
            for (int i = 0; i < 3 && i < tokens.Length; i++)
                int.TryParse(tokens[i], out parts[i]);
            return parts;
        }

        var r = ParseParts(remoteTag);
        var l = ParseParts(localVersion);
        for (int i = 0; i < 3; i++)
        {
            if (r[i] != l[i]) return r[i].CompareTo(l[i]);
        }
        return 0;
    }

    public static WindowsUpdateInfo? ParseVersionJson(string body, long localCode, string repo = BridgeConfig.GitHubRepo)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            long remoteCode = root.TryGetProperty("version_code", out var vc) && vc.TryGetInt64(out var l) ? l : 0L;
            if (remoteCode <= localCode) return null;

            string vName = root.TryGetProperty("version_name", out var vn) ? (vn.GetString() ?? remoteCode.ToString()) : remoteCode.ToString();
            string exeUrl = root.TryGetProperty("exe_url", out var eu) ? (eu.GetString() ?? "") : "";
            if (string.IsNullOrWhiteSpace(exeUrl)) exeUrl = GetGitHubDefaultExeUrl(repo);
            string notes = root.TryGetProperty("notes", out var nt) ? (nt.GetString() ?? "") : "";
            return new WindowsUpdateInfo(remoteCode, vName, exeUrl, notes);
        }
        catch
        {
            return null;
        }
    }

    public static WindowsUpdateInfo? ParseGitHubReleaseApiJson(string body, long localCode, string localVersion)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            string tag = root.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? "").Trim() : "";
            string cleanVer = tag.TrimStart('v', 'V');
            if (string.IsNullOrEmpty(cleanVer) || CompareSemver(cleanVer, localVersion) <= 0)
                return null;

            string exeUrl = "";
            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    var name = asset.TryGetProperty("name", out var nEl) ? (nEl.GetString() ?? "") : "";
                    if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        exeUrl = asset.TryGetProperty("browser_download_url", out var uEl) ? (uEl.GetString() ?? "") : "";
                        if (!string.IsNullOrWhiteSpace(exeUrl)) break;
                    }
                }
            }
            if (string.IsNullOrWhiteSpace(exeUrl)) return null;

            string notes = root.TryGetProperty("body", out var bodyEl) ? (bodyEl.GetString() ?? "") : "";
            if (string.IsNullOrWhiteSpace(notes))
                notes = "A new version of Custroll for Windows is available on GitHub Releases.";

            return new WindowsUpdateInfo(localCode + 1L, cleanVer, exeUrl, notes);
        }
        catch
        {
            return null;
        }
    }

    public static async Task<WindowsUpdateInfo?> CheckForUpdateAsync(CancellationToken ct = default)
    {
        var cb = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        // 1. Primary: GitHub Releases CDN windows_version.json (no API rate limit)
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{GetGitHubVersionJsonUrl()}?_={cb}");
            req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            req.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoCache = true, NoStore = true };
            using var resp = await Http.SendAsync(req, ct);
            if (resp.IsSuccessStatusCode)
            {
                var body = await resp.Content.ReadAsStringAsync(ct);
                if (!string.IsNullOrWhiteSpace(body))
                    return ParseVersionJson(body, BridgeConfig.AppVersionCode, BridgeConfig.GitHubRepo);
            }
        }
        catch
        {
            // Fall through to GitHub Releases REST API fallback
        }

        // 2. Fallback: GitHub Releases REST API
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, GetGitHubLatestApiUrl());
            req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            req.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json");
            using var resp = await Http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) return null;
            var body = await resp.Content.ReadAsStringAsync(ct);
            return ParseGitHubReleaseApiJson(body, BridgeConfig.AppVersionCode, BridgeConfig.AppVersion);
        }
        catch
        {
            return null;
        }
    }

    public static async Task<string> DownloadUpdateAsync(
        WindowsUpdateInfo info,
        Action<int, double, double, bool> onProgress,
        CancellationToken ct = default)
    {
        var cb = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var sep = info.ExeUrl.Contains('?') ? "&" : "?";
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{info.ExeUrl}{sep}_={cb}");
        req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        req.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoCache = true, NoStore = true };
        using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();

        long totalBytes = resp.Content.Headers.ContentLength ?? -1L;
        var unique = Guid.NewGuid().ToString("N")[..8];
        var tempExe = Path.Combine(Path.GetTempPath(), $"Custroll_update_v{info.VersionCode}_{unique}.exe");

        try
        {
            await using (var input = await resp.Content.ReadAsStreamAsync(ct))
            await using (var output = new FileStream(tempExe, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var buf = new byte[16 * 1024];
                long downloaded = 0;
                long lastTick = 0;
                while (true)
                {
                    int n = await input.ReadAsync(buf, ct);
                    if (n == 0) break;
                    await output.WriteAsync(buf.AsMemory(0, n), ct);
                    downloaded += n;

                    long now = Environment.TickCount64;
                    if (now - lastTick > 75 || (totalBytes > 0 && downloaded >= totalBytes))
                    {
                        lastTick = now;
                        double dlMb = downloaded / (1024.0 * 1024.0);
                        double totMb = totalBytes > 0 ? totalBytes / (1024.0 * 1024.0) : 0.0;
                        int pct = totalBytes > 0 ? (int)Math.Clamp((downloaded * 100L) / totalBytes, 0, 100) : 0;
                        onProgress(pct, dlMb, totMb, totalBytes <= 0);
                    }
                }
            }

            // Validate PE 'MZ' header so a bad download never corrupts the installed EXE
            var header = new byte[2];
            using (var fs = File.OpenRead(tempExe))
            {
                if (fs.Length < 1024 || fs.Read(header, 0, 2) < 2 || !IsValidPeHeader(header))
                {
                    try { File.Delete(tempExe); } catch { }
                    throw new InvalidDataException("Downloaded update file is not a valid Windows executable.");
                }
            }

            return tempExe;
        }
        catch
        {
            try { if (File.Exists(tempExe)) File.Delete(tempExe); } catch { }
            throw;
        }
    }

    /// <summary>
    /// Builds a self-contained batch updater script that works cleanly without a console window
    /// (uses ping instead of timeout, retries copy across drives/AV locks, relaunches with working dir).
    /// </summary>
    public static string BuildUpdaterScript(int pid, string downloadedExePath, string targetExePath)
    {
        var targetDir = Path.GetDirectoryName(targetExePath) ?? Path.GetTempPath();
        return string.Join("\r\n", new[]
        {
            "@echo off",
            "setlocal",
            $"set \"PID={pid}\"",
            $"set \"SRC={downloadedExePath}\"",
            $"set \"DST={targetExePath}\"",
            $"set \"DIR={targetDir}\"",
            "set /a WAIT_TRIES=0",
            ":waitloop",
            "tasklist /FI \"PID eq %PID%\" /NH 2>NUL | findstr /R \"\\<%PID%\\>\" >NUL",
            "if not errorlevel 1 (",
            "  set /a WAIT_TRIES+=1",
            "  if %WAIT_TRIES% GEQ 40 goto do_copy",
            "  ping -n 2 127.0.0.1 >NUL",
            "  goto waitloop",
            ")",
            ":do_copy",
            "ping -n 2 127.0.0.1 >NUL",
            "set /a COPY_TRIES=0",
            ":copyloop",
            "copy /Y \"%SRC%\" \"%DST%\" >NUL 2>&1",
            "if errorlevel 1 (",
            "  set /a COPY_TRIES+=1",
            "  if %COPY_TRIES% GEQ 25 goto launch",
            "  ping -n 2 127.0.0.1 >NUL",
            "  goto copyloop",
            ")",
            "del /F /Q \"%SRC%\" >NUL 2>&1",
            ":launch",
            "start \"\" /D \"%DIR%\" \"%DST%\"",
            "(goto) 2>NUL & del /F /Q \"%~f0\" >NUL 2>&1"
        });
    }

    public static void LaunchSelfReplaceAndExit(string downloadedExePath, Action beforeExit)
    {
        var currentExe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(currentExe) || !currentExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Cannot locate running executable path for self-update.");

        int pid = Environment.ProcessId;
        var unique = Guid.NewGuid().ToString("N")[..6];
        var batPath = Path.Combine(Path.GetTempPath(), $"custroll_apply_update_{pid}_{unique}.cmd");
        var script = BuildUpdaterScript(pid, downloadedExePath, currentExe);
        File.WriteAllText(batPath, script, System.Text.Encoding.ASCII);

        try { beforeExit(); } catch { }

        Process.Start(new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/c \"\"{batPath}\"\"",
            WorkingDirectory = Path.GetTempPath(),
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        });

        // Terminate immediately so the OS releases the file lock on Custroll.exe right away.
        // Application.Exit() alone can stall inside a modal ShowDialog() or background threads.
        Environment.Exit(0);
    }
}
