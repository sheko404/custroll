using System.Drawing;
using System.Net.Http;

namespace Custroll.Windows;

/// <summary>
/// Keyboard-accessible hotkey capture box:
/// Focus -> press Space to start capturing -> press combo -> Enter commits, Escape cancels.
/// Shows the hotkey combo as readable text (e.g. "Ctrl+Shift+Escape").
/// </summary>
public sealed class HotkeyPickerBox : TextBox
{
    private string _committedValue;
    private string? _pendingValue;
    public bool IsCapturing { get; private set; }
    public string CommittedHotkey => _committedValue;
    public string? PendingHotkey => _pendingValue;

    public event Action<string>? HotkeyCommitted;
    public event Action<string>? CaptureStateChanged;

    public HotkeyPickerBox(string initialHotkey)
    {
        _committedValue = string.IsNullOrWhiteSpace(initialHotkey) ? "Ctrl+Shift+Escape" : initialHotkey.Trim();
        ReadOnly = true;
        ShortcutsEnabled = false;
        AccessibleName = "Global Stop Hotkey";
        AccessibleDescription = "Focus and press Space to capture a new hotkey combo, then press Enter to commit or Escape to cancel.";
        Text = _committedValue;
    }

    public void SetCommittedValue(string value)
    {
        _committedValue = string.IsNullOrWhiteSpace(value) ? "Ctrl+Shift+Escape" : value.Trim();
        _pendingValue = null;
        IsCapturing = false;
        Text = _committedValue;
    }

    public bool HandlePickerKey(Keys keyData)
    {
        var keyCode = keyData & Keys.KeyCode;
        bool ctrl = (keyData & Keys.Control) == Keys.Control;
        bool alt = (keyData & Keys.Alt) == Keys.Alt;
        bool shift = (keyData & Keys.Shift) == Keys.Shift;
        bool hasMod = ctrl || alt || shift;

        if (!IsCapturing)
        {
            if (keyCode == Keys.Space && !hasMod)
            {
                IsCapturing = true;
                _pendingValue = null;
                Text = "Press key combo... (Enter to save, Esc to cancel)";
                CaptureStateChanged?.Invoke("Capturing: press a key combo with Ctrl/Alt/Shift, then Enter to commit or Escape to cancel.");
                return true;
            }
            return false;
        }

        // Bare Escape cancels capture
        if (keyCode == Keys.Escape && !hasMod)
        {
            IsCapturing = false;
            _pendingValue = null;
            Text = _committedValue;
            CaptureStateChanged?.Invoke("Capture cancelled. Press Space to capture a new hotkey.");
            return true;
        }

        // Bare Enter commits pending combo (or cancels if none pressed)
        if (keyCode == Keys.Return && !hasMod)
        {
            IsCapturing = false;
            if (!string.IsNullOrWhiteSpace(_pendingValue))
            {
                _committedValue = _pendingValue!;
                _pendingValue = null;
                Text = _committedValue;
                HotkeyCommitted?.Invoke(_committedValue);
            }
            else
            {
                Text = _committedValue;
                CaptureStateChanged?.Invoke("No key combo pressed. Press Space to try again.");
            }
            return true;
        }

        // Ignore lone modifier presses while waiting for the main key
        if (BridgeConfig.IsModifierKey(keyCode))
            return true;

        var formatted = BridgeConfig.FormatHotkey(ctrl, alt, shift, keyCode);
        if (formatted != null)
        {
            _pendingValue = formatted;
            Text = $"{formatted}  (Enter to commit, Esc to cancel)";
            CaptureStateChanged?.Invoke($"Captured {formatted}. Press Enter to commit or Escape to cancel.");
        }
        else
        {
            CaptureStateChanged?.Invoke("Include Ctrl, Alt, or Shift (for example: Ctrl+Shift+Escape).");
        }
        return true;
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (HandlePickerKey(keyData))
            return true;
        return base.ProcessCmdKey(ref msg, keyData);
    }

    protected override void OnLostFocus(EventArgs e)
    {
        base.OnLostFocus(e);
        if (IsCapturing)
        {
            IsCapturing = false;
            _pendingValue = null;
            Text = _committedValue;
        }
    }
}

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
    public CheckBox AutoUpdateCheckBox { get; }
    public CheckBox HideSensitiveCheckBox { get; }
    public Button ManageApprovalsButton { get; }
    public Button ClearApprovalsButton { get; }
    public HotkeyPickerBox StopHotkeyTextBox { get; }
    public Label HotkeyStatusLabel { get; }
    public Button AuditLogButton { get; }
    public Button ForgetDeviceButton { get; }
    public Button CheckUpdatesButton { get; }
    private readonly Button _closeBtn;
    private readonly Action<WindowsUpdateInfo>? _onUpdateFound;
    private readonly Action? _onServerUrlChanged;
    private readonly Action? _onDeviceForgotten;
    private readonly Func<string, (bool Ok, string Error)>? _onTryRegisterHotkey;
    private bool _suppressSwitchSync;
    private static readonly HttpClient DeviceHttp = new() { Timeout = TimeSpan.FromSeconds(15) };

    public SettingsForm(
        int? initialSavedApprovalsCount = null,
        Action<WindowsUpdateInfo>? onUpdateFound = null,
        Action? onServerUrlChanged = null,
        Action? onDeviceForgotten = null,
        Func<string, (bool Ok, string Error)>? onTryRegisterHotkey = null)
    {
        _onUpdateFound = onUpdateFound;
        _onServerUrlChanged = onServerUrlChanged;
        _onDeviceForgotten = onDeviceForgotten;
        _onTryRegisterHotkey = onTryRegisterHotkey;

        Text = "Settings";
        Size = new Size(460, 665);
        MinimumSize = new Size(420, 635);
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

        AutoUpdateCheckBox = new CheckBox
        {
            Text = "Auto update",
            AccessibleName = "Auto update",
            Checked = BridgeConfig.GetAutoUpdateEnabled(),
            AutoSize = true,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252),
            Location = new Point(0, 170),
            Cursor = Cursors.Hand
        };
        AutoUpdateCheckBox.CheckedChanged += async (_, _) =>
        {
            if (_suppressSwitchSync) return;
            await AppSettingsManager.SyncAutoUpdateAsync(AutoUpdateCheckBox.Checked);
        };

        HideSensitiveCheckBox = new CheckBox
        {
            Text = "Hide passwords and one-time codes from the agent",
            AccessibleName = "Hide passwords and one-time codes from the agent",
            Checked = BridgeConfig.GetHideSensitiveEnabled(),
            AutoSize = true,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252),
            Location = new Point(0, 204),
            Cursor = Cursors.Hand
        };
        HideSensitiveCheckBox.CheckedChanged += async (_, _) =>
        {
            if (_suppressSwitchSync) return;
            await AppSettingsManager.SyncHideSensitiveAsync(HideSensitiveCheckBox.Checked);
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

        StopHotkeyTextBox = new HotkeyPickerBox(BridgeConfig.GetStopHotkey())
        {
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 10f),
            Location = new Point(0, 256),
            Size = new Size(400, 28)
        };

        HotkeyStatusLabel = new Label
        {
            AccessibleName = "Hotkey Registration Status",
            AutoSize = false,
            Size = new Size(400, 34),
            Location = new Point(0, 286),
            Font = new Font("Segoe UI", 8.5f),
            ForeColor = string.IsNullOrWhiteSpace(BridgeConfig.HotkeyRegistrationError)
                ? Color.FromArgb(148, 163, 184)
                : Color.FromArgb(248, 113, 113),
            Text = string.IsNullOrWhiteSpace(BridgeConfig.HotkeyRegistrationError)
                ? "Focus field and press Space to capture, Enter to commit, Esc to cancel."
                : BridgeConfig.HotkeyRegistrationError
        };

        StopHotkeyTextBox.CaptureStateChanged += msg =>
        {
            HotkeyStatusLabel.ForeColor = Color.FromArgb(250, 204, 21);
            HotkeyStatusLabel.Text = msg;
        };

        StopHotkeyTextBox.HotkeyCommitted += committed =>
        {
            var previous = BridgeConfig.GetStopHotkey();
            if (_onTryRegisterHotkey != null)
            {
                var (ok, err) = _onTryRegisterHotkey(committed);
                if (ok)
                {
                    BridgeConfig.SetStopHotkey(committed);
                    StopHotkeyTextBox.SetCommittedValue(committed);
                    HotkeyStatusLabel.ForeColor = Color.FromArgb(74, 222, 128);
                    HotkeyStatusLabel.Text = $"Registered global stop hotkey: {committed}";
                }
                else
                {
                    // Keep the previous working hotkey persisted and displayed on screen
                    StopHotkeyTextBox.SetCommittedValue(previous);
                    HotkeyStatusLabel.ForeColor = Color.FromArgb(248, 113, 113);
                    HotkeyStatusLabel.Text = string.IsNullOrWhiteSpace(err)
                        ? $"Failed to register '{committed}'. Keeping '{previous}'."
                        : err;
                }
            }
            else
            {
                BridgeConfig.SetStopHotkey(committed);
                HotkeyStatusLabel.ForeColor = Color.FromArgb(74, 222, 128);
                HotkeyStatusLabel.Text = $"Saved global stop hotkey: {committed}";
            }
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

        ForgetDeviceButton = new Button
        {
            Text = "Forget This Device",
            AccessibleName = "Forget This Device",
            Size = new Size(210, 38),
            Location = new Point(0, 342),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(153, 27, 27),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        ForgetDeviceButton.FlatAppearance.BorderSize = 0;
        ForgetDeviceButton.Click += async (_, _) => await ForgetThisDeviceAsync();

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
        bodyPanel.Controls.Add(AutoUpdateCheckBox);
        bodyPanel.Controls.Add(HideSensitiveCheckBox);
        bodyPanel.Controls.Add(ClearApprovalsButton);
        bodyPanel.Controls.Add(ManageApprovalsButton);
        bodyPanel.Controls.Add(hotkeyLabel);
        bodyPanel.Controls.Add(StopHotkeyTextBox);
        bodyPanel.Controls.Add(HotkeyStatusLabel);
        bodyPanel.Controls.Add(CheckUpdatesButton);
        bodyPanel.Controls.Add(AuditLogButton);
        bodyPanel.Controls.Add(ForgetDeviceButton);
        bodyPanel.Resize += (_, _) =>
        {
            SaveServerUrlButton.Location = new Point(Math.Max(140, bodyPanel.Width - SaveServerUrlButton.Width), 27);
            ServerUrlTextBox.Width = Math.Max(120, SaveServerUrlButton.Left - 8);
            PairingSecretTextBox.Width = Math.Max(120, SaveServerUrlButton.Left - 8);
            StopHotkeyTextBox.Width = Math.Max(180, bodyPanel.Width);
            HotkeyStatusLabel.Width = Math.Max(180, bodyPanel.Width);
        };

        root.Controls.Add(bodyPanel);
        root.Controls.Add(btnBar);
        Controls.Add(root);

        AcceptButton = _closeBtn;
        CancelButton = _closeBtn;

        RepositionButtons();

        if (!initialSavedApprovalsCount.HasValue)
        {
            Shown += async (_, _) =>
            {
                await RefreshSavedApprovalsVisibilityAsync();
                await RefreshAppSettingsFromServerAsync();
            };
        }
    }

    private async Task RefreshAppSettingsFromServerAsync()
    {
        var (ok, autoUpd, hideSens) = await AppSettingsManager.FetchSettingsAsync();
        if (!IsDisposed && ok)
        {
            _suppressSwitchSync = true;
            try
            {
                AutoUpdateCheckBox.Checked = autoUpd;
                HideSensitiveCheckBox.Checked = hideSens;
            }
            finally
            {
                _suppressSwitchSync = false;
            }
        }
    }

    private void RepositionButtons()
    {
        ClearApprovalsButton.Location = new Point(0, 242);
        ManageApprovalsButton.Location = new Point(218, 242);
        int y = ClearApprovalsButton.Visible ? 292 : 242;
        foreach (Control c in StopHotkeyTextBox.Parent?.Controls ?? new Control.ControlCollection(this))
        {
            if (c is Label l && l.Text == "Global Stop Hotkey")
            {
                l.Location = new Point(0, y);
                break;
            }
        }
        StopHotkeyTextBox.Location = new Point(0, y + 24);
        HotkeyStatusLabel.Location = new Point(0, y + 54);
        CheckUpdatesButton.Location = new Point(0, y + 94);
        AuditLogButton.Location = new Point(218, y + 94);
        ForgetDeviceButton.Location = new Point(0, y + 142);
    }

    private async Task ForgetThisDeviceAsync()
    {
        var confirm = MessageBox.Show(
            this,
            "Are you sure you want to forget this device? This revokes its credential on the server, unbinds its agent code, and disconnects it.",
            "Forget This Device",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);
        if (confirm != DialogResult.Yes) return;

        ForgetDeviceButton.Enabled = false;
        bool serverRevoked = false;
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        var devSecret = BridgeConfig.GetDeviceSecret();
        var devId = BridgeConfig.GetDeviceId();
        if (!string.IsNullOrWhiteSpace(httpBase) && !string.IsNullOrWhiteSpace(devSecret) && !string.IsNullOrWhiteSpace(devId))
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Delete, $"{httpBase}/api/devices/{Uri.EscapeDataString(devId)}");
                req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
                req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
                using var resp = await DeviceHttp.SendAsync(req);
                serverRevoked = resp.IsSuccessStatusCode || resp.StatusCode == System.Net.HttpStatusCode.NotFound;
            }
            catch { }
        }

        _onDeviceForgotten?.Invoke();
        BridgeConfig.ClearDeviceCredentials();
        if (IsDisposed) return;

        ForgetDeviceButton.Enabled = true;
        PairingSecretTextBox.Text = "";
        ClearApprovalsButton.Visible = false;
        ManageApprovalsButton.Visible = false;
        RepositionButtons();
        MessageBox.Show(
            this,
            serverRevoked
                ? "This device has been revoked on the server and forgotten locally."
                : "Local device credentials were cleared. If the server was unreachable, revoke this device once it is back online.",
            "Device Forgotten",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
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
