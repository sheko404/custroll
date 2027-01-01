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
    public TextBox PairingSecretTextBox { get; }
    public Button SaveServerUrlButton { get; }
    public CheckBox TwoFactorCheckBox { get; }
    public Button ManageApprovalsButton { get; }
    public Button ClearApprovalsButton { get; }
    public ComboBox StopHotkeyComboBox { get; }
    public Button AuditLogButton { get; }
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
        Size = new Size(460, 495);
        MinimumSize = new Size(420, 465);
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

        var pairLabel = new Label
        {
            Text = "Pairing Secret",
            AutoSize = true,
            ForeColor = Color.FromArgb(203, 213, 225),
            Location = new Point(0, 66)
        };

        PairingSecretTextBox = new TextBox
        {
            AccessibleName = "Pairing Secret",
            PlaceholderText = "Server pairing secret (from setup.sh)",
            UseSystemPasswordChar = true,
            Text = BridgeConfig.GetPairingSecret(),
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 10f),
            Location = new Point(0, 90),
            Size = new Size(305, 28)
        };

        SaveServerUrlButton = new Button
        {
            Text = "Save",
            AccessibleName = "Save Server Settings",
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
            var pairSec = PairingSecretTextBox.Text.Trim();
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
            if (!string.IsNullOrWhiteSpace(pairSec))
            {
                BridgeConfig.SetPairingSecret(pairSec);
                changed = true;
            }
            ServerUrlTextBox.Text = BridgeConfig.GetHttpBaseUrl();
            if (changed)
            {
                _onServerUrlChanged?.Invoke();
                MessageBox.Show(
                    this,
                    "Server settings saved.",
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
            Location = new Point(0, 136),
            Cursor = Cursors.Hand
        };

        TwoFactorCheckBox.CheckedChanged += async (_, _) =>
        {
            bool enabled = TwoFactorCheckBox.Checked;
            await TwoFactorManager.SyncSettingToServerAsync(enabled);
        };

        ManageApprovalsButton = new Button
        {
            Text = "Manage Saved Approvals",
            AccessibleName = "Manage Saved Approvals",
            Size = new Size(195, 38),
            Location = new Point(218, 180),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            Visible = initialSavedApprovalsCount.HasValue && initialSavedApprovalsCount.Value > 0
        };
        ManageApprovalsButton.FlatAppearance.BorderSize = 0;
        ManageApprovalsButton.Click += async (_, _) => await OpenManageApprovalsDialogAsync();

        ClearApprovalsButton = new Button
        {
            Text = "Clear Saved Approvals",
            AccessibleName = "Clear Saved Approvals",
            Size = new Size(210, 38),
            Location = new Point(0, 180),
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
                ManageApprovalsButton.Visible = false;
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

        var hotkeyLabel = new Label
        {
            Text = "Global Stop Hotkey",
            AutoSize = true,
            ForeColor = Color.FromArgb(203, 213, 225),
            Location = new Point(0, 232)
        };

        StopHotkeyComboBox = new ComboBox
        {
            AccessibleName = "Global Stop Hotkey",
            DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 10f),
            Location = new Point(0, 256),
            Size = new Size(210, 28)
        };
        StopHotkeyComboBox.Items.AddRange(BridgeConfig.StopHotkeyPresets);
        var savedHk = BridgeConfig.GetStopHotkey();
        int hkIdx = StopHotkeyComboBox.Items.IndexOf(savedHk);
        StopHotkeyComboBox.SelectedIndex = hkIdx >= 0 ? hkIdx : 0;
        StopHotkeyComboBox.SelectedIndexChanged += (_, _) =>
        {
            if (StopHotkeyComboBox.SelectedItem is string s)
                BridgeConfig.SetStopHotkey(s);
        };

        AuditLogButton = new Button
        {
            Text = "Activity Audit Log",
            AccessibleName = "Activity Audit Log",
            Size = new Size(195, 38),
            Location = new Point(218, 294),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        AuditLogButton.FlatAppearance.BorderSize = 0;
        AuditLogButton.Click += async (_, _) => await OpenAuditLogDialogAsync();

        CheckUpdatesButton = new Button
        {
            Text = "Check for Updates",
            AccessibleName = "Check for Updates",
            Size = new Size(210, 38),
            Location = new Point(0, 180),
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
        bodyPanel.Controls.Add(pairLabel);
        bodyPanel.Controls.Add(PairingSecretTextBox);
        bodyPanel.Controls.Add(SaveServerUrlButton);
        bodyPanel.Controls.Add(TwoFactorCheckBox);
        bodyPanel.Controls.Add(ClearApprovalsButton);
        bodyPanel.Controls.Add(ManageApprovalsButton);
        bodyPanel.Controls.Add(hotkeyLabel);
        bodyPanel.Controls.Add(StopHotkeyComboBox);
        bodyPanel.Controls.Add(CheckUpdatesButton);
        bodyPanel.Controls.Add(AuditLogButton);
        bodyPanel.Resize += (_, _) =>
        {
            SaveServerUrlButton.Location = new Point(Math.Max(140, bodyPanel.Width - SaveServerUrlButton.Width), 27);
            ServerUrlTextBox.Width = Math.Max(120, SaveServerUrlButton.Left - 8);
            PairingSecretTextBox.Width = Math.Max(120, SaveServerUrlButton.Left - 8);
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
        int y = ClearApprovalsButton.Visible ? 230 : 180;
        foreach (Control c in StopHotkeyComboBox.Parent?.Controls ?? new Control.ControlCollection(this))
        {
            if (c is Label l && l.Text == "Global Stop Hotkey")
            {
                l.Location = new Point(0, y);
                break;
            }
        }
        StopHotkeyComboBox.Location = new Point(0, y + 24);
        CheckUpdatesButton.Location = new Point(0, y + 64);
        AuditLogButton.Location = new Point(218, y + 64);
    }

    private async Task OpenAuditLogDialogAsync()
    {
        var entries = await AuditLogManager.FetchRecentAsync(50);
        if (IsDisposed) return;

        using var dlg = new Form
        {
            Text = $"Activity Audit Log (Last {entries.Count})",
            Size = new Size(560, 400),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            BackColor = Color.FromArgb(11, 17, 32),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 9.5f)
        };
        var box = new TextBox
        {
            AccessibleName = "Activity Audit Log",
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(226, 232, 240),
            Font = new Font("Consolas", 9f),
            Text = entries.Count == 0
                ? "No agent activity recorded yet."
                : string.Join(Environment.NewLine + Environment.NewLine, entries.Select(e =>
                    $"{e.TimeIso} | {e.Endpoint} | 2FA: {e.TwoFactorDecision}{Environment.NewLine}" +
                    $"  Device: {e.DeviceId} | IP: {e.ClientIp} | Agent: {e.AgentName}"))
        };
        var bar = new Panel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(8) };
        var closeBtn = new Button
        {
            Text = "Close",
            AccessibleName = "Close",
            Size = new Size(92, 30),
            Location = new Point(445, 7),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            DialogResult = DialogResult.OK
        };
        closeBtn.FlatAppearance.BorderSize = 0;
        bar.Controls.Add(closeBtn);
        dlg.Controls.Add(box);
        dlg.Controls.Add(bar);
        dlg.AcceptButton = closeBtn;
        dlg.CancelButton = closeBtn;
        dlg.ShowDialog(this);
    }

    private async Task RefreshSavedApprovalsVisibilityAsync()
    {
        var (ok, _, count) = await TwoFactorManager.GetSettingsInfoAsync();
        if (!IsDisposed && ok)
        {
            ClearApprovalsButton.Visible = count > 0;
            ManageApprovalsButton.Visible = count > 0;
            RepositionButtons();
        }
    }

    private async Task OpenManageApprovalsDialogAsync()
    {
        var (ok, rules) = await TwoFactorManager.GetRulesAsync();
        if (IsDisposed) return;
        if (!ok || rules.Count == 0)
        {
            MessageBox.Show(this, "No saved approvals found.", "Saved Approvals", MessageBoxButtons.OK, MessageBoxIcon.Information);
            await RefreshSavedApprovalsVisibilityAsync();
            return;
        }

        using var dlg = new Form
        {
            Text = "Saved Approvals",
            Size = new Size(460, 320),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            BackColor = Color.FromArgb(11, 17, 32),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 9.5f)
        };
        var listBox = new ListBox
        {
            AccessibleName = "Saved Approvals List",
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252)
        };
        foreach (var r in rules)
        {
            var exp = r.ExpiresAtSec > 0
                ? DateTimeOffset.FromUnixTimeSeconds(r.ExpiresAtSec).ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                : "n/a";
            var ag = string.IsNullOrWhiteSpace(r.AgentName) ? "" : $" ({r.AgentName})";
            listBox.Items.Add($"{r.ClientIp}{ag} | {r.Mode} | expires {exp}");
        }
        if (listBox.Items.Count > 0) listBox.SelectedIndex = 0;

        var bar = new Panel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(8) };
        var revokeBtn = new Button
        {
            Text = "Revoke Selected",
            AccessibleName = "Revoke Selected",
            Size = new Size(140, 32),
            Location = new Point(8, 7),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(220, 38, 38),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
        };
        revokeBtn.FlatAppearance.BorderSize = 0;
        revokeBtn.Click += async (_, _) =>
        {
            int idx = listBox.SelectedIndex;
            if (idx < 0 || idx >= rules.Count) return;
            var target = rules[idx];
            if (await TwoFactorManager.RevokeRuleAsync(target.RuleId))
            {
                rules.RemoveAt(idx);
                listBox.Items.RemoveAt(idx);
                if (listBox.Items.Count > 0) listBox.SelectedIndex = 0;
                if (rules.Count == 0) dlg.Close();
            }
        };
        var closeBtn = new Button
        {
            Text = "Close",
            AccessibleName = "Close",
            Size = new Size(90, 32),
            Location = new Point(345, 7),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White
        };
        closeBtn.FlatAppearance.BorderSize = 0;
        closeBtn.Click += (_, _) => dlg.Close();

        bar.Controls.Add(revokeBtn);
        bar.Controls.Add(closeBtn);
        dlg.Controls.Add(listBox);
        dlg.Controls.Add(bar);
        dlg.ShowDialog(this);
        await RefreshSavedApprovalsVisibilityAsync();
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
