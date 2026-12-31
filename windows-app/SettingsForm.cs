using System.Drawing;

namespace Custroll.Windows;

/// <summary>
/// Clean, standard Settings window for Custroll for Windows.
/// - "Server URL" input + "Save" button for self-hosted Custroll servers
/// - "Enable Two-Factor Authentication" checkbox (enabled by default, optional to disable)
/// - "Clear Saved Approvals" button (hidden when 0 approvals exist; Yes/No confirm + OK dialog)
/// - "Check for Updates" button (queries GitHub Releases without auto-downloading)
/// </summary>
public sealed class SettingsForm : Form
{
    public TextBox ServerUrlTextBox { get; }
    public Button SaveServerUrlButton { get; }
    public CheckBox TwoFactorCheckBox { get; }
    public Button ClearApprovalsButton { get; }
    public Button CheckUpdatesButton { get; }
    private readonly Button _closeBtn;
    private readonly Action<WindowsUpdateInfo>? _onUpdateFound;
    private readonly Action? _onServerUrlChanged;

    public SettingsForm(
        int? initialSavedApprovalsCount = null,
        Action<WindowsUpdateInfo>? onUpdateFound = null,
        Action? onServerUrlChanged = null)
    {
        _onUpdateFound = onUpdateFound;
        _onServerUrlChanged = onServerUrlChanged;

        Text = "Settings";
        Size = new Size(460, 360);
        MinimumSize = new Size(420, 330);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.FromArgb(11, 17, 32);
        ForeColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 10f);

        var root = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20)
        };

        var serverLabel = new Label
        {
            Text = "Server URL",
            AutoSize = true,
            ForeColor = Color.FromArgb(203, 213, 225),
            Location = new Point(0, 4)
        };

        ServerUrlTextBox = new TextBox
        {
            AccessibleName = "Server URL",
            PlaceholderText = "https://bridge.example.com",
            Text = BridgeConfig.GetHttpBaseUrl(),
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 10f),
            Location = new Point(0, 28),
            Size = new Size(305, 28)
        };

        SaveServerUrlButton = new Button
        {
            Text = "Save",
            AccessibleName = "Save Server URL",
            Size = new Size(88, 30),
            Location = new Point(313, 27),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        SaveServerUrlButton.FlatAppearance.BorderSize = 0;
        SaveServerUrlButton.Click += async (_, _) =>
        {
            var raw = ServerUrlTextBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(raw))
            {
                MessageBox.Show(
                    this,
                    "Please enter your Custroll server URL (for example: https://bridge.example.com).",
                    "Server URL",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return;
            }
            bool changed = BridgeConfig.SetServerUrl(raw);
            ServerUrlTextBox.Text = BridgeConfig.GetHttpBaseUrl();
            if (changed)
            {
                _onServerUrlChanged?.Invoke();
                MessageBox.Show(
                    this,
                    "Server URL saved.",
                    "Settings",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                await RefreshSavedApprovalsVisibilityAsync();
            }
        };

        TwoFactorCheckBox = new CheckBox
        {
            Text = "Enable Two-Factor Authentication",
            AccessibleName = "Enable Two-Factor Authentication",
            Checked = BridgeConfig.GetTwoFactorEnabled(),
            AutoSize = true,
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252),
            Location = new Point(0, 76),
            Cursor = Cursors.Hand
        };

        TwoFactorCheckBox.CheckedChanged += async (_, _) =>
        {
            bool enabled = TwoFactorCheckBox.Checked;
            await TwoFactorManager.SyncSettingToServerAsync(enabled);
        };

        ClearApprovalsButton = new Button
        {
            Text = "Clear Saved Approvals",
            AccessibleName = "Clear Saved Approvals",
            Size = new Size(210, 38),
            Location = new Point(0, 120),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            Visible = initialSavedApprovalsCount.HasValue && initialSavedApprovalsCount.Value > 0
        };
        ClearApprovalsButton.FlatAppearance.BorderSize = 0;
        ClearApprovalsButton.Click += async (_, _) =>
        {
            var confirm = MessageBox.Show(
                this,
                "Are you sure you want to clear your saved approvals?",
                "Clear Saved Approvals",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (confirm != DialogResult.Yes) return;

            ClearApprovalsButton.Enabled = false;
            var (ok, _) = await TwoFactorManager.ClearSavedApprovalsAsync();
            if (IsDisposed) return;

            ClearApprovalsButton.Enabled = true;
            if (ok)
            {
                ClearApprovalsButton.Visible = false;
                RepositionButtons();
                MessageBox.Show(
                    this,
                    "Your saved approvals have been cleared.",
                    "Approvals Cleared",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            else
            {
                MessageBox.Show(
                    this,
                    "Could not reach server to clear saved approvals.",
                    "Error",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
        };

        CheckUpdatesButton = new Button
        {
            Text = "Check for Updates",
            AccessibleName = "Check for Updates",
            Size = new Size(210, 38),
            Location = new Point(0, 120),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(56, 189, 248),
            ForeColor = Color.FromArgb(11, 17, 32),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        CheckUpdatesButton.FlatAppearance.BorderSize = 0;
        CheckUpdatesButton.Click += async (_, _) => await CheckForUpdatesAsync();

        var btnBar = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 44
        };

        _closeBtn = new Button
        {
            Text = "Close",
            AccessibleName = "Close",
            Size = new Size(106, 36),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            DialogResult = DialogResult.OK,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _closeBtn.FlatAppearance.BorderSize = 0;
        _closeBtn.Click += (_, _) => Close();

        btnBar.Controls.Add(_closeBtn);
        btnBar.Resize += (_, _) => _closeBtn.Location = new Point(btnBar.Width - _closeBtn.Width, 4);

        var bodyPanel = new Panel { Dock = DockStyle.Fill };
        bodyPanel.Controls.Add(serverLabel);
        bodyPanel.Controls.Add(ServerUrlTextBox);
        bodyPanel.Controls.Add(SaveServerUrlButton);
        bodyPanel.Controls.Add(TwoFactorCheckBox);
        bodyPanel.Controls.Add(ClearApprovalsButton);
        bodyPanel.Controls.Add(CheckUpdatesButton);
        bodyPanel.Resize += (_, _) =>
        {
            SaveServerUrlButton.Location = new Point(Math.Max(140, bodyPanel.Width - SaveServerUrlButton.Width), 27);
            ServerUrlTextBox.Width = Math.Max(120, SaveServerUrlButton.Left - 8);
        };

        root.Controls.Add(bodyPanel);
        root.Controls.Add(btnBar);
        Controls.Add(root);

        AcceptButton = _closeBtn;
        CancelButton = _closeBtn;

        RepositionButtons();

        if (!initialSavedApprovalsCount.HasValue)
        {
            Shown += async (_, _) => await RefreshSavedApprovalsVisibilityAsync();
        }
    }

    private void RepositionButtons()
    {
        CheckUpdatesButton.Location = new Point(0, ClearApprovalsButton.Visible ? 170 : 120);
    }

    private async Task RefreshSavedApprovalsVisibilityAsync()
    {
        var (ok, _, count) = await TwoFactorManager.GetSettingsInfoAsync();
        if (!IsDisposed && ok)
        {
            ClearApprovalsButton.Visible = count > 0;
            RepositionButtons();
        }
    }

    private async Task CheckForUpdatesAsync()
    {
        CheckUpdatesButton.Enabled = false;
        CheckUpdatesButton.Text = "Checking...";
        try
        {
            var info = await WindowsUpdateChecker.CheckForUpdateAsync();
            if (IsDisposed) return;
            if (info != null)
            {
                if (_onUpdateFound != null)
                {
                    _onUpdateFound(info);
                }
                else
                {
                    using var dlg = new UpdateDialogForm(info, beforeRestart: () => { }, autoStartDownload: false);
                    dlg.ShowDialog(this);
                }
            }
            else
            {
                MessageBox.Show(
                    this,
                    $"Custroll for Windows is already up to date (v{BridgeConfig.AppVersion}).",
                    "Up to Date",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
        }
        finally
        {
            if (!IsDisposed)
            {
                CheckUpdatesButton.Enabled = true;
                CheckUpdatesButton.Text = "Check for Updates";
            }
        }
    }
}
