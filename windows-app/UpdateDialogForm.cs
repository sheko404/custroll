using System.Drawing;

namespace Custroll.Windows;

public sealed class UpdateDialogForm : Form
{
    private readonly WindowsUpdateInfo _info;
    private readonly Action _beforeRestart;
    private readonly ProgressBar _progressBar;
    private readonly Label _progressLabel;
    private readonly Button _laterBtn;
    private readonly Button _startBtn;
    private CancellationTokenSource? _cts;

    public UpdateDialogForm(WindowsUpdateInfo info, Action beforeRestart, bool autoStartDownload = false)
    {
        _info = info;
        _beforeRestart = beforeRestart;

        Text = $"Update Available (v{info.VersionName})";
        Size = new Size(460, 310);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        BackColor = Color.FromArgb(30, 41, 59);
        ForeColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 10f);

        var root = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20) };

        var titleLbl = new Label
        {
            Text = $"Update Available (v{info.VersionName})",
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252),
            Dock = DockStyle.Top,
            Height = 32
        };

        var notesBox = new TextBox
        {
            AccessibleName = "Update Release Notes",
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(203, 213, 225),
            BorderStyle = BorderStyle.None,
            Text = string.IsNullOrWhiteSpace(info.Notes) ? "A new version of Custroll for Windows is ready to install." : info.Notes
        };

        var progPanel = new Panel { Dock = DockStyle.Bottom, Height = 54, Padding = new Padding(0, 10, 0, 4), Visible = false };
        _progressBar = new ProgressBar { Dock = DockStyle.Top, Height = 16, Minimum = 0, Maximum = 100 };
        _progressLabel = new Label
        {
            Text = "Downloading update... 0%",
            ForeColor = Color.FromArgb(56, 189, 248),
            Dock = DockStyle.Bottom,
            Height = 22
        };
        progPanel.Controls.Add(_progressBar);
        progPanel.Controls.Add(_progressLabel);

        var btnPanel = new Panel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(0, 8, 0, 0) };
        _laterBtn = new Button
        {
            Text = "Later",
            AccessibleName = "Later",
            Size = new Size(96, 36),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(203, 213, 225),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _laterBtn.FlatAppearance.BorderSize = 0;
        _laterBtn.Click += (_, _) => { _cts?.Cancel(); Close(); };

        _startBtn = new Button
        {
            Text = "Update Now",
            AccessibleName = "Update Now",
            Size = new Size(134, 36),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(56, 189, 248),
            ForeColor = Color.FromArgb(11, 17, 32),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _startBtn.FlatAppearance.BorderSize = 0;
        _startBtn.Click += async (_, _) => await BeginDownloadAsync(progPanel);

        btnPanel.Controls.Add(_laterBtn);
        btnPanel.Controls.Add(_startBtn);
        btnPanel.Resize += (_, _) =>
        {
            _startBtn.Location = new Point(btnPanel.Width - _startBtn.Width, 8);
            _laterBtn.Location = new Point(_startBtn.Left - _laterBtn.Width - 10, 8);
        };

        root.Controls.Add(notesBox);
        root.Controls.Add(titleLbl);
        root.Controls.Add(progPanel);
        root.Controls.Add(btnPanel);
        Controls.Add(root);

        AcceptButton = _startBtn;
        CancelButton = _laterBtn;

        if (autoStartDownload)
        {
            Shown += async (_, _) => await BeginDownloadAsync(progPanel);
        }
    }

    private async Task BeginDownloadAsync(Panel progPanel)
    {
        _cts?.Cancel();
        _cts = new CancellationTokenSource();
        ControlBox = false;
        _laterBtn.Enabled = false;
        _startBtn.Enabled = false;
        _startBtn.Text = "Downloading...";
        progPanel.Visible = true;
        _progressBar.Style = ProgressBarStyle.Continuous;
        _progressBar.Value = 0;
        _progressLabel.Text = "Downloading update... 0%";

        try
        {
            var downloadedPath = await WindowsUpdateChecker.DownloadUpdateAsync(
                _info,
                (pct, dlMb, totMb, indeterminate) =>
                {
                    if (IsDisposed || !IsHandleCreated) return;
                    BeginInvoke(() =>
                    {
                        if (IsDisposed) return;
                        if (indeterminate)
                        {
                            _progressBar.Style = ProgressBarStyle.Marquee;
                            _progressLabel.Text = $"Downloading update... {dlMb:0.00} MB";
                        }
                        else
                        {
                            _progressBar.Style = ProgressBarStyle.Continuous;
                            _progressBar.Value = Math.Clamp(pct, 0, 100);
                            _progressLabel.Text = $"Downloading update... {pct}% ({dlMb:0.00} / {totMb:0.00} MB)";
                        }
                    });
                },
                _cts.Token);

            if (IsDisposed) return;
            _progressBar.Value = 100;
            _progressLabel.Text = "Download complete! Restarting Custroll...";
            await Task.Delay(250);
            WindowsUpdateChecker.LaunchSelfReplaceAndExit(downloadedPath, _beforeRestart);
        }
        catch (OperationCanceledException)
        {
            // User closed or cancelled cleanly
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            ControlBox = true;
            _laterBtn.Enabled = true;
            _startBtn.Enabled = true;
            _startBtn.Text = "Retry";
            _progressLabel.Text = $"Download failed: {ex.Message}";
        }
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _cts?.Cancel();
        _cts?.Dispose();
        base.OnFormClosed(e);
    }
}
