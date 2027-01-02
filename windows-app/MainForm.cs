using System.Drawing;
using System.Media;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace Custroll.Windows;

/// <summary>
/// Clean, lightweight Custroll Windows UI matching the Android app:
/// - Header + Connection Status badge
/// - Built-in updater Start button + update available banner
/// - Connect / Disconnect toggle button
/// - "Run in Background" button (appears when connected -> hides into System Tray)
/// - Agent Prompt card with Change Code, Copy Prompt, and Read-Only Prompt Box
///   (uses its own isolated 8-char Windows pairing code separate from Android)
/// - System Tray icon with right-click / Applications key menu: Open Window, Disconnect, Exit
/// </summary>
public sealed class MainForm : Form
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };

    private readonly Label _statusBadge;
    private readonly Button _settingsBtn;
    private readonly Panel _pending2faBannerWrap;
    private readonly Button _pending2faBannerBtn;
    private readonly Panel _agentActiveBannerWrap;
    private readonly Button _agentActiveBannerBtn;
    private readonly Panel _hotkeyErrorBannerWrap;
    private readonly Button _hotkeyErrorBannerBtn;
    private readonly Button _updateBannerBtn;
    private readonly Panel _updateBannerWrap;
    private readonly Button _connectBtn;
    private readonly Button _runInBgBtn;
    private readonly Panel _runInBgWrap;
    private readonly Button _changeCodeBtn;
    private readonly Button _copyPromptBtn;
    private readonly TextBox _promptBox;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _trayDisconnectItem;
    private readonly ToolStripMenuItem _trayPending2faItem;

    private enum TrayBalloonAction { None, UpdateAvailable, IncomingCall, TwoFactorAuth }

    private TwoFactorApprovalForm? _active2faForm;
    private ControlStatusOverlayForm? _controlOverlay;
    private const int StopHotkeyIdA = 0x5109;
    private const int StopHotkeyIdB = 0x510A;
    private int _activeStopHotkeyId = StopHotkeyIdA;
    private string _registeredHotkeySpec = "";
    private bool _hotkeyRegistered;

    private readonly WindowsBridgeController _controller;
    private readonly BridgeWebSocketClient _wsClient;
    private readonly Action _uiListener;
    private readonly System.Windows.Forms.Timer _bgUpdateTimer;
    private WindowsUpdateInfo? _pendingUpdate;
    private long _lastNotifiedUpdateCode;
    private bool _autoUpdating;
    private TrayBalloonAction _lastBalloonAction = TrayBalloonAction.None;

    public MainForm()
    {
        Text = $"Custroll v{BridgeConfig.AppVersion} — Windows";
        Size = new Size(560, 680);
        MinimumSize = new Size(460, 520);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(11, 17, 32);
        ForeColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 10f);

        _controller = new WindowsBridgeController();
        _wsClient = new BridgeWebSocketClient(_controller);
        CallManager.UiInvoker = this;

        var root = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20)
        };

        // Header row: "Custroll" + status badge + Settings icon button
        var header = new Panel { Dock = DockStyle.Top, Height = 44 };
        var titleLbl = new Label
        {
            Text = "Custroll",
            Font = new Font("Segoe UI", 20f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252),
            AutoSize = true,
            Location = new Point(0, 2)
        };
        _statusBadge = new Label
        {
            Text = "Disconnected",
            AccessibleName = "Connection Status",
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(148, 163, 184),
            BackColor = Color.FromArgb(30, 41, 59),
            AutoSize = false,
            Size = new Size(155, 32),
            TextAlign = ContentAlignment.MiddleCenter,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _settingsBtn = new Button
        {
            Text = "\u2699",
            AccessibleName = "Settings",
            Font = new Font("Segoe UI Symbol", 14f, FontStyle.Regular),
            ForeColor = Color.FromArgb(248, 250, 252),
            BackColor = Color.FromArgb(30, 41, 59),
            FlatStyle = FlatStyle.Flat,
            Size = new Size(38, 32),
            Cursor = Cursors.Hand,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _settingsBtn.FlatAppearance.BorderSize = 0;
        _settingsBtn.Click += (_, _) => OpenSettingsDialog();

        header.Controls.Add(titleLbl);
        header.Controls.Add(_statusBadge);
        header.Controls.Add(_settingsBtn);
        header.Resize += (_, _) =>
        {
            _settingsBtn.Location = new Point(header.Width - _settingsBtn.Width, 6);
            _statusBadge.Location = new Point(_settingsBtn.Left - _statusBadge.Width - 8, 6);
        };

        // Pending 2FA login request banner (shown immediately when a login request awaits approval)
        _pending2faBannerWrap = new Panel { Dock = DockStyle.Top, Height = 46, Padding = new Padding(0, 6, 0, 2), Visible = false };
        _pending2faBannerBtn = new Button
        {
            Text = "Someone is trying to log in — Click to Review",
            AccessibleName = "Pending Two-Factor Login Request",
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(245, 158, 11),
            ForeColor = Color.FromArgb(11, 17, 32),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _pending2faBannerBtn.FlatAppearance.BorderSize = 0;
        _pending2faBannerBtn.Click += (_, _) => OpenTwoFactorApprovalDialog();
        _pending2faBannerWrap.Controls.Add(_pending2faBannerBtn);

        // Active agent control banner (visible whenever an agent is actively controlling this PC)
        _agentActiveBannerWrap = new Panel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(0, 6, 0, 2), Visible = false };
        _agentActiveBannerBtn = new Button
        {
            Text = "Agent Is Controlling This PC — Click or Press Hotkey to Stop",
            AccessibleName = "Agent Active Control Stop Banner",
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(185, 28, 28),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _agentActiveBannerBtn.FlatAppearance.BorderSize = 0;
        _agentActiveBannerBtn.Click += (_, _) => EmergencyDisconnect();
        _agentActiveBannerWrap.Controls.Add(_agentActiveBannerBtn);

        // Hotkey registration failure warning banner (visible if RegisterHotKey fails)
        _hotkeyErrorBannerWrap = new Panel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(0, 6, 0, 2), Visible = false };
        _hotkeyErrorBannerBtn = new Button
        {
            Text = "Emergency stop hotkey could not be registered — Click to change in Settings",
            AccessibleName = "Hotkey Registration Warning",
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(180, 83, 9),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _hotkeyErrorBannerBtn.FlatAppearance.BorderSize = 0;
        _hotkeyErrorBannerBtn.Click += (_, _) => OpenSettingsDialog();
        _hotkeyErrorBannerWrap.Controls.Add(_hotkeyErrorBannerBtn);

        // Update available banner (hidden unless a background check discovers a newer version; manual check lives in Settings)
        _updateBannerWrap = new Panel { Dock = DockStyle.Top, Height = 44, Padding = new Padding(0, 6, 0, 4), Visible = false };
        _updateBannerBtn = new Button
        {
            Text = "Update Available",
            AccessibleName = "Update Available",
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(250, 204, 21),
            ForeColor = Color.FromArgb(11, 17, 32),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _updateBannerBtn.FlatAppearance.BorderSize = 0;
        _updateBannerBtn.Click += (_, _) =>
        {
            if (_pendingUpdate != null) ShowUpdateDialog(_pendingUpdate, autoStart: false);
            else OpenSettingsDialog();
        };
        _updateBannerWrap.Controls.Add(_updateBannerBtn);

        // Connect / Disconnect button (dedicated brand colors: green for Connect, red for Disconnect)
        var connectWrap = new Panel { Dock = DockStyle.Top, Height = 64, Padding = new Padding(0, 6, 0, 8) };
        _connectBtn = new Button
        {
            Text = "Connect",
            AccessibleName = "Connect",
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(22, 163, 74),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 13.5f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _connectBtn.FlatAppearance.BorderSize = 0;
        _connectBtn.Click += (_, _) => ToggleConnection();
        connectWrap.Controls.Add(_connectBtn);

        // "Run in Background" button (shown once Connect is pressed)
        _runInBgWrap = new Panel { Dock = DockStyle.Top, Height = 52, Padding = new Padding(0, 0, 0, 12), Visible = false };
        _runInBgBtn = new Button
        {
            Text = "Run in Background",
            AccessibleName = "Run in Background",
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _runInBgBtn.FlatAppearance.BorderSize = 0;
        _runInBgBtn.Click += (_, _) => HideToSystemTray();
        _runInBgWrap.Controls.Add(_runInBgBtn);

        // Prompt Card
        var card = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(30, 41, 59),
            Padding = new Padding(14)
        };

        var cardHeader = new Panel { Dock = DockStyle.Top, Height = 42 };
        var promptTitle = new Label
        {
            Text = "Agent Prompt",
            Font = new Font("Segoe UI", 12f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252),
            AutoSize = true,
            Location = new Point(0, 8)
        };

        _copyPromptBtn = new Button
        {
            Text = "Copy Prompt",
            AccessibleName = "Copy Prompt",
            Size = new Size(116, 34),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(14, 165, 233),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _copyPromptBtn.FlatAppearance.BorderSize = 0;
        _copyPromptBtn.Click += (_, _) => CopyPrompt();

        _changeCodeBtn = new Button
        {
            Text = "Change Code",
            AccessibleName = "Change Code",
            Size = new Size(112, 34),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _changeCodeBtn.FlatAppearance.BorderSize = 0;
        _changeCodeBtn.Click += async (_, _) => await RotateCodeAsync();

        cardHeader.Controls.Add(promptTitle);
        cardHeader.Controls.Add(_changeCodeBtn);
        cardHeader.Controls.Add(_copyPromptBtn);
        cardHeader.Resize += (_, _) =>
        {
            _copyPromptBtn.Location = new Point(cardHeader.Width - _copyPromptBtn.Width, 2);
            _changeCodeBtn.Location = new Point(_copyPromptBtn.Left - _changeCodeBtn.Width - 8, 2);
        };

        _promptBox = new TextBox
        {
            AccessibleName = "Agent Prompt Read-Only Box",
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(226, 232, 240),
            BorderStyle = BorderStyle.None,
            Font = new Font("Consolas", 9.5f),
            Text = "Preparing your ready-to-use Windows agent prompt..."
        };

        card.Controls.Add(_promptBox);
        card.Controls.Add(cardHeader);

        // WinForms dock order: Fill first, then Top controls from bottom to top
        root.Controls.Add(card);
        root.Controls.Add(_runInBgWrap);
        root.Controls.Add(connectWrap);
        root.Controls.Add(_updateBannerWrap);
        root.Controls.Add(_hotkeyErrorBannerWrap);
        root.Controls.Add(_agentActiveBannerWrap);
        root.Controls.Add(_pending2faBannerWrap);
        root.Controls.Add(header);
        Controls.Add(root);

        // System tray icon with right-click / Applications key options
        var trayMenu = new ContextMenuStrip();
        _trayPending2faItem = new ToolStripMenuItem("Review Pending Login Request...", null, (_, _) => OpenTwoFactorApprovalDialog())
        {
            Visible = false,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
        };
        trayMenu.Items.Add(_trayPending2faItem);
        trayMenu.Items.Add("Open Window", null, (_, _) => RestoreFromSystemTray());
        trayMenu.Items.Add("Settings...", null, (_, _) => { RestoreFromSystemTray(); OpenSettingsDialog(); });
        _trayDisconnectItem = new ToolStripMenuItem("Disconnect", null, (_, _) => EmergencyDisconnect());
        trayMenu.Items.Add(_trayDisconnectItem);
        trayMenu.Items.Add(new ToolStripSeparator());
        trayMenu.Items.Add("Exit", null, (_, _) =>
        {
            _wsClient.Stop();
            if (_trayIcon != null) _trayIcon.Visible = false;
            Application.Exit();
        });

        _trayIcon = new NotifyIcon
        {
            Icon = SystemIcons.Application,
            Text = "Custroll — Windows AI Bridge",
            ContextMenuStrip = trayMenu,
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => RestoreFromSystemTray();
        _trayIcon.BalloonTipClicked += (_, _) => OnTrayBalloonClicked();

        // WhatsApp-style background call notification when an agent calls while in tray
        CallManager.OnIncomingCallAlert = (caller, _) =>
        {
            if (IsHandleCreated && !IsDisposed)
            {
                BeginInvoke(() =>
                {
                    _lastBalloonAction = TrayBalloonAction.IncomingCall;
                    _trayIcon.ShowBalloonTip(
                        8000,
                        $"Incoming Call — {caller}",
                        "Your Custroll agent is calling. Click here or press Answer on the call popup.",
                        ToolTipIcon.Info);
                });
            }
        };

        // Immediate Two-Factor Authentication notification when anything logs in to this code
        TwoFactorManager.OnTwoFactorRequest = req =>
        {
            if (IsHandleCreated && !IsDisposed)
            {
                BeginInvoke(() =>
                {
                    _lastBalloonAction = TrayBalloonAction.TwoFactorAuth;
                    _pending2faBannerBtn.Text = $"Someone is trying to log in ({req.ClientIp}) — Click to Review";
                    _pending2faBannerWrap.Visible = true;
                    _trayPending2faItem.Visible = true;
                    try { SystemSounds.Exclamation.Play(); } catch { }
                    _trayIcon.ShowBalloonTip(
                        15000,
                        "Someone is trying to log in",
                        $"IP: {req.ClientIp} ({req.Location})\nClick this notification to view details and allow or deny.",
                        ToolTipIcon.Warning);
                });
            }
        };

        TwoFactorManager.OnTwoFactorCancelled = _ =>
        {
            if (IsHandleCreated && !IsDisposed)
            {
                BeginInvoke(() =>
                {
                    bool hasActive = TwoFactorManager.GetActiveRequest() != null;
                    _pending2faBannerWrap.Visible = hasActive;
                    _trayPending2faItem.Visible = hasActive;
                });
            }
        };

        BridgeConfig.OnServerUpdated = (version, summary) =>
        {
            if (IsHandleCreated && !IsDisposed)
            {
                BeginInvoke(() =>
                {
                    _lastBalloonAction = TrayBalloonAction.None;
                    var title = string.IsNullOrWhiteSpace(version)
                        ? "Custroll Server Updated"
                        : $"Custroll Server Updated (v{version})";
                    var body = string.IsNullOrWhiteSpace(summary) ? "Server update applied." : summary;
                    _trayIcon.ShowBalloonTip(10000, title, body, ToolTipIcon.Info);
                });
            }
        };

        // Periodic background update check every 2 minutes (works whether connected, disconnected, or in tray)
        _bgUpdateTimer = new System.Windows.Forms.Timer { Interval = 2 * 60 * 1000 };
        _bgUpdateTimer.Tick += async (_, _) => await CheckForUpdatesSilentlyAsync();
        _bgUpdateTimer.Start();

        _uiListener = () =>
        {
            if (IsHandleCreated && !IsDisposed)
                BeginInvoke(RefreshUi);
        };
        BridgeConfig.AddListener(_uiListener);

        Shown += async (_, _) =>
        {
            RefreshUi();
            if (!BridgeConfig.GetSetupDone())
            {
                using var intro = new FirstUseForm();
                intro.ShowDialog(this);
            }

            if (string.IsNullOrWhiteSpace(BridgeConfig.GetHttpBaseUrl()))
                ShowServerNotConfiguredPrompt();
            else if (string.IsNullOrWhiteSpace(BridgeConfig.GetDeviceSecret()) || string.IsNullOrWhiteSpace(BridgeConfig.GetToken()))
                await RequestNewCodeAsync();
            else
                _promptBox.Text = BuildAgentPrompt(BridgeConfig.GetToken());

            // Silently check for Windows updates in background (via GitHub Releases)
            await CheckForUpdatesSilentlyAsync();
        };
    }

    private void HideToSystemTray()
    {
        ShowInTaskbar = false;
        Hide();
        _lastBalloonAction = TrayBalloonAction.None;
        _trayIcon.ShowBalloonTip(
            2500,
            "Custroll Running in Background",
            "Custroll is still connected in the system tray. Calls and update alerts will appear automatically.",
            ToolTipIcon.Info);
    }

    private void OnTrayBalloonClicked()
    {
        if (_lastBalloonAction == TrayBalloonAction.TwoFactorAuth)
        {
            OpenTwoFactorApprovalDialog();
        }
        else if (_lastBalloonAction == TrayBalloonAction.IncomingCall)
        {
            CallManager.FocusIncomingCallWindow();
        }
        else if (_lastBalloonAction == TrayBalloonAction.UpdateAvailable)
        {
            RestoreFromSystemTray();
            if (_pendingUpdate != null) ShowUpdateDialog(_pendingUpdate, autoStart: false);
        }
    }

    private void OpenSettingsDialog()
    {
        bool serverChanged = false;
        using var dlg = new SettingsForm(
            onUpdateFound: info =>
            {
                _pendingUpdate = info;
                _updateBannerBtn.Text = $"Update Available (v{info.VersionName})";
                _updateBannerWrap.Visible = true;
                ShowUpdateDialog(info, autoStart: false);
            },
            onServerUrlChanged: () =>
            {
                serverChanged = true;
                if (BridgeConfig.IsBridgeRunning)
                    _wsClient.Stop();
            },
            onDeviceForgotten: () =>
            {
                if (BridgeConfig.IsBridgeRunning)
                    _wsClient.Stop();
                _promptBox.Text = "This device has been forgotten. Enter your Server Pairing Secret in Settings to pair again.";
            },
            onTryRegisterHotkey: spec => TryApplyGlobalStopHotkey(spec));
        dlg.ShowDialog(this);
        if (serverChanged)
        {
            RefreshUi();
            if (string.IsNullOrWhiteSpace(BridgeConfig.GetHttpBaseUrl()))
                ShowServerNotConfiguredPrompt();
            else
                _ = RequestNewCodeAsync();
        }
        if (!_hotkeyRegistered)
            RegisterGlobalStopHotkey();
        RefreshUi();
    }

    private void EmergencyDisconnect()
    {
        if (BridgeConfig.IsBridgeRunning)
        {
            _wsClient.Stop();
            try { SystemSounds.Hand.Play(); } catch { }
            BridgeConfig.Log($"Emergency stop triggered ({BridgeConfig.GetStopHotkey()}). Disconnected.");
        }
        BridgeConfig.SetAgentControlling(false);
        HideControlOverlay();
        RefreshUi();
    }

    private (bool Ok, string Error) TryApplyGlobalStopHotkey(string newSpec)
    {
        if (!IsHandleCreated || IsDisposed) return (false, "Window handle is not ready.");
        var spec = (newSpec ?? "").Trim();
        if (!BridgeConfig.TryParseHotkey(spec, out uint mods, out uint vk))
        {
            return (false, $"Invalid emergency stop hotkey '{spec}'. Choose a combo with Ctrl, Alt, or Shift.");
        }
        if (_hotkeyRegistered && string.Equals(_registeredHotkeySpec, spec, StringComparison.OrdinalIgnoreCase))
        {
            BridgeConfig.SetStopHotkey(spec);
            BridgeConfig.HotkeyRegistrationError = "";
            RefreshUi();
            return (true, "");
        }

        // Register the new combo FIRST using the alternate hotkey ID so a failure NEVER
        // unregisters or loses the existing working emergency stop hotkey.
        int nextId = _activeStopHotkeyId == StopHotkeyIdA ? StopHotkeyIdB : StopHotkeyIdA;
        bool registeredNew = NativeWin32.RegisterHotKey(Handle, nextId, mods, vk);
        if (!registeredNew)
        {
            int errCode = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            var keepNote = _hotkeyRegistered && !string.IsNullOrWhiteSpace(_registeredHotkeySpec)
                ? $" Keeping previous hotkey '{_registeredHotkeySpec}'."
                : "";
            var failMsg = $"Could not register '{spec}' (Win32 error {errCode}; likely used by another app).{keepNote}";
            BridgeConfig.Log(failMsg);
            return (false, failMsg);
        }

        if (_hotkeyRegistered)
        {
            try { NativeWin32.UnregisterHotKey(Handle, _activeStopHotkeyId); } catch { }
        }
        _activeStopHotkeyId = nextId;
        _registeredHotkeySpec = spec;
        _hotkeyRegistered = true;
        BridgeConfig.SetStopHotkey(spec);
        BridgeConfig.HotkeyRegistrationError = "";
        BridgeConfig.Log($"Global emergency stop hotkey registered: {spec}");
        RefreshUi();
        return (true, "");
    }

    private (bool Ok, string Error) RegisterGlobalStopHotkey()
    {
        var spec = BridgeConfig.GetStopHotkey();
        var res = TryApplyGlobalStopHotkey(spec);
        if (!res.Ok && !_hotkeyRegistered)
        {
            BridgeConfig.HotkeyRegistrationError = res.Error;
            RefreshUi();
        }
        return res;
    }

    private void UnregisterGlobalStopHotkey()
    {
        if (_hotkeyRegistered && IsHandleCreated)
        {
            try { NativeWin32.UnregisterHotKey(Handle, _activeStopHotkeyId); } catch { }
            _hotkeyRegistered = false;
            _registeredHotkeySpec = "";
        }
    }

    private void ShowOrUpdateControlOverlay(string summary)
    {
        if (_controlOverlay == null || _controlOverlay.IsDisposed)
        {
            _controlOverlay = new ControlStatusOverlayForm(() =>
            {
                if (IsHandleCreated && !IsDisposed)
                    BeginInvoke(EmergencyDisconnect);
            });
        }
        _controlOverlay.UpdateIndicator(summary, BridgeConfig.GetStopHotkey());
        if (!_controlOverlay.Visible)
            _controlOverlay.Show();
    }

    private void HideControlOverlay()
    {
        if (_controlOverlay != null && !_controlOverlay.IsDisposed && _controlOverlay.Visible)
            _controlOverlay.Hide();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        RegisterGlobalStopHotkey();
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == NativeWin32.WM_HOTKEY && _hotkeyRegistered && m.WParam.ToInt32() == _activeStopHotkeyId)
        {
            EmergencyDisconnect();
            return;
        }
        base.WndProc(ref m);
    }

    private void OpenTwoFactorApprovalDialog()
    {
        var req = TwoFactorManager.GetActiveRequest();
        if (req == null) return;

        if (_active2faForm != null && !_active2faForm.IsDisposed)
        {
            _active2faForm.BringToFront();
            _active2faForm.Activate();
            return;
        }

        var form = new TwoFactorApprovalForm(req);
        _active2faForm = form;
        form.FormClosed += (_, _) =>
        {
            if (_active2faForm == form) _active2faForm = null;
            bool hasActive = TwoFactorManager.GetActiveRequest() != null;
            _pending2faBannerWrap.Visible = hasActive;
            _trayPending2faItem.Visible = hasActive;
        };
        form.Show();
        form.BringToFront();
        form.Activate();
    }

    private void RestoreFromSystemTray()
    {
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        BringToFront();
        Activate();
    }

    private void ToggleConnection()
    {
        if (BridgeConfig.IsBridgeRunning)
        {
            _wsClient.Stop();
        }
        else
        {
            if (string.IsNullOrWhiteSpace(BridgeConfig.GetHttpBaseUrl()))
            {
                MessageBox.Show(this, "Set your self-hosted Custroll server URL in Settings first.", "Server URL Required", MessageBoxButtons.OK, MessageBoxIcon.Information);
                OpenSettingsDialog();
                return;
            }
            if (string.IsNullOrWhiteSpace(BridgeConfig.GetDeviceSecret()) || string.IsNullOrWhiteSpace(BridgeConfig.GetToken()))
            {
                _ = RequestNewCodeAsync();
                return;
            }
            _wsClient.Start();
        }
        RefreshUi();
        _ = CheckForUpdatesSilentlyAsync();
    }

    private void CopyPrompt()
    {
        var txt = _promptBox.Text.Trim();
        if (string.IsNullOrEmpty(txt)) return;
        try
        {
            Clipboard.SetText(txt);
            var old = _copyPromptBtn.Text;
            _copyPromptBtn.Text = "Copied!";
            var timer = new System.Windows.Forms.Timer { Interval = 1400 };
            timer.Tick += (_, _) => { timer.Stop(); timer.Dispose(); if (!IsDisposed) _copyPromptBtn.Text = old; };
            timer.Start();
        }
        catch { }
    }

    private async Task CheckForUpdatesSilentlyAsync()
    {
        if (!BridgeConfig.GetAutoUpdateEnabled() || _autoUpdating)
            return;
        try
        {
            var info = await WindowsUpdateChecker.CheckForUpdateAsync();
            if (info == null || IsDisposed || !BridgeConfig.GetAutoUpdateEnabled()) return;
            _pendingUpdate = info;
            _updateBannerBtn.Text = $"Update Available (v{info.VersionName})";
            _updateBannerWrap.Visible = true;

            // When Auto update is ON and no agent is actively controlling this PC,
            // automatically download, verify, and self-replace with the new version.
            if (!BridgeConfig.IsAgentControlling)
            {
                _autoUpdating = true;
                try
                {
                    var downloadedPath = await WindowsUpdateChecker.DownloadUpdateAsync(info, (_, _, _, _) => { });
                    if (!IsDisposed && BridgeConfig.GetAutoUpdateEnabled() && !BridgeConfig.IsAgentControlling)
                    {
                        WindowsUpdateChecker.LaunchSelfReplaceAndExit(downloadedPath, () =>
                        {
                            _wsClient.Stop();
                            if (_trayIcon != null) _trayIcon.Visible = false;
                        });
                        return;
                    }
                    try { if (File.Exists(downloadedPath)) File.Delete(downloadedPath); } catch { }
                }
                catch
                {
                    // Fall back to banner + tray notification if auto-download/install fails
                }
                finally
                {
                    _autoUpdating = false;
                }
            }

            // Notify once per newly discovered version (works whether connected, disconnected, or in tray)
            if (info.VersionCode > _lastNotifiedUpdateCode)
            {
                _lastNotifiedUpdateCode = info.VersionCode;
                _lastBalloonAction = TrayBalloonAction.UpdateAvailable;
                try { SystemSounds.Asterisk.Play(); } catch { }
                _trayIcon.ShowBalloonTip(
                    10000,
                    $"Update Available (v{info.VersionName})",
                    "A new version of Custroll for Windows is available. Click here to update.",
                    ToolTipIcon.Info);
            }
        }
        catch { }
    }

    private void ShowUpdateDialog(WindowsUpdateInfo info, bool autoStart)
    {
        using var dlg = new UpdateDialogForm(
            info,
            beforeRestart: () =>
            {
                _wsClient.Stop();
                if (_trayIcon != null) _trayIcon.Visible = false;
            },
            autoStartDownload: autoStart);
        dlg.ShowDialog(this);
    }

    private static string BuildAgentPrompt(string code)
    {
        var baseUrl = BridgeConfig.GetHttpBaseUrl();
        var machine = BridgeConfig.GetDeviceName();
        return string.Join(Environment.NewLine, new[]
        {
            $"You can control my Windows PC ({machine}) using Custroll v{BridgeConfig.AppVersion}.",
            $"My private 8-character Windows pairing code is: {code}",
            "",
            "1. Browser control:",
            $"   Open: {baseUrl}/control (enter your 8-character code on the page)",
            "",
            "2. HTTP / curl API (text-first, deterministic, strict tree_generation guard):",
            $"   Full guide & coordinate rules: GET {baseUrl}/agent-guide (with Authorization header)",
            $"   Auth header: Authorization: Bearer {code} (never pass the code in URL query strings)",
            $"   - GET {baseUrl}/api/about | GET {baseUrl}/api/device_info | GET {baseUrl}/api/state",
            $"   - GET {baseUrl}/api/screen?format=text (NVDA-style hybrid UIA3 + MSAA/IAccessible tree with Chromium/Electron wake-up, stable keys, tree_generation; falls back to screenshot + mouse tap when accessibility_coverage='sparse')",
            $"   - GET {baseUrl}/api/find?text=... | GET {baseUrl}/api/packages?q=...",
            $"   - GET {baseUrl}/api/wait?until=idle|text|text_gone|screen_change|package|notification|toast&timeout_ms=5000",
            $"   - GET {baseUrl}/api/notifications | GET {baseUrl}/api/toasts",
            $"   - POST {baseUrl}/api/click | POST {baseUrl}/api/tap | POST {baseUrl}/api/type | POST {baseUrl}/api/paste | POST {baseUrl}/api/key",
            $"   - POST {baseUrl}/api/clipboard | GET /api/clipboard | DELETE /api/clipboard",
            $"   - POST {baseUrl}/api/launch | POST {baseUrl}/api/open | POST {baseUrl}/api/open_url | POST {baseUrl}/api/force-stop",
            $"   - POST {baseUrl}/api/batch | POST {baseUrl}/api/scroll_until | POST {baseUrl}/api/swipe | POST {baseUrl}/api/hold_and_drag | POST {baseUrl}/api/gesture | POST {baseUrl}/api/reset",
            $"   - POST {baseUrl}/api/call (rings this Windows PC like a phone call & plays agent audio or TTS when answered; supports delay_seconds / at scheduling)",
            $"   - POST {baseUrl}/api/files/upload | GET {baseUrl}/api/files/list | POST {baseUrl}/api/files/pull",
            $"   - GET {baseUrl}/api/screenshot?raw=true&scale=0.5 (or pass thumbnail:true on any write action)",
            "",
            "3. MCP (OpenClaw, Hermes, Claude, Cursor):",
            $"   Streamable HTTP URL: {baseUrl}/mcp/",
            $"   Header: Authorization: Bearer {code}"
        });
    }

    private void ShowServerNotConfiguredPrompt()
    {
        _promptBox.Text = string.Join(Environment.NewLine, new[]
        {
            "No Custroll server URL is configured yet.",
            "",
            "Open Settings (top right) and enter your self-hosted Custroll server URL",
            "(for example: https://bridge.example.com) to generate your private 8-character pairing code."
        });
    }

    private async Task RequestNewCodeAsync()
    {
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(httpBase))
        {
            ShowServerNotConfiguredPrompt();
            return;
        }
        var devName = BridgeConfig.GetDeviceName();
        var devId = BridgeConfig.GetDeviceId();
        var devSecret = BridgeConfig.GetDeviceSecret();
        var pairingSecret = BridgeConfig.GetPairingSecret();

        if (string.IsNullOrWhiteSpace(devSecret) && string.IsNullOrWhiteSpace(pairingSecret))
        {
            _promptBox.Text = $"Enter your Server Pairing Secret in Settings to pair this PC with {httpBase}.";
            return;
        }

        try
        {
            HttpRequestMessage req;
            if (!string.IsNullOrWhiteSpace(devSecret))
            {
                var payload = JsonSerializer.Serialize(new { label = $"windows-{devName}" });
                req = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/codes/new")
                {
                    Content = new StringContent(payload, Encoding.UTF8, "application/json")
                };
                req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
                req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            }
            else
            {
                var payload = JsonSerializer.Serialize(new { label = $"windows-{devName}", device_id = devId });
                req = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/devices/pair")
                {
                    Content = new StringContent(payload, Encoding.UTF8, "application/json")
                };
                req.Headers.TryAddWithoutValidation("X-Custroll-Pairing-Secret", pairingSecret);
            }

            using (req)
            using (var resp = await Http.SendAsync(req))
            {
                resp.EnsureSuccessStatusCode();
                var body = await resp.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(body);
                var code = (doc.RootElement.GetProperty("code").GetString() ?? "").Trim().ToUpperInvariant();
                if (doc.RootElement.TryGetProperty("device_secret", out var secEl))
                {
                    var returnedSecret = (secEl.GetString() ?? "").Trim();
                    if (!string.IsNullOrEmpty(returnedSecret))
                        BridgeConfig.SetDeviceSecret(returnedSecret);
                }
                if (doc.RootElement.TryGetProperty("device_id", out var idEl))
                {
                    var returnedId = (idEl.GetString() ?? "").Trim();
                    if (!string.IsNullOrEmpty(returnedId))
                        BridgeConfig.SetDeviceId(returnedId);
                }
                BridgeConfig.Save(BridgeConfig.GetServerUrl(), code, devName);
                _promptBox.Text = BuildAgentPrompt(code);
                // Sync default Two-Factor Authentication setting (enabled by default) immediately
                await TwoFactorManager.SyncSettingToServerAsync(BridgeConfig.GetTwoFactorEnabled());
            }
        }
        catch (Exception ex)
        {
            _promptBox.Text = $"Could not pair with Custroll server ({httpBase}). Check your Server URL and Pairing Secret in Settings.{Environment.NewLine}Error: {ex.Message}";
        }
    }

    private async Task RotateCodeAsync()
    {
        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(httpBase))
        {
            MessageBox.Show(this, "Set your self-hosted Custroll server URL in Settings first.", "Server URL Required", MessageBoxButtons.OK, MessageBoxIcon.Information);
            OpenSettingsDialog();
            return;
        }
        if (string.IsNullOrWhiteSpace(devSecret))
        {
            await RequestNewCodeAsync();
            return;
        }
        var devName = BridgeConfig.GetDeviceName();
        _changeCodeBtn.Enabled = false;
        _changeCodeBtn.Text = "Changing...";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/codes/rotate")
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);

            using var resp = await Http.SendAsync(req);
            resp.EnsureSuccessStatusCode();
            var body = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            var newCode = (doc.RootElement.GetProperty("code").GetString() ?? "").Trim().ToUpperInvariant();
            BridgeConfig.Save(BridgeConfig.GetServerUrl(), newCode, devName);
            _promptBox.Text = BuildAgentPrompt(newCode);

            if (BridgeConfig.IsBridgeRunning)
                _wsClient.Start();

            MessageBox.Show(this, $"Here is your new Windows code: {newCode}\n\nYour old Windows code has been removed and your prompt has been updated.", "New Code Ready", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not change code: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _changeCodeBtn.Enabled = true;
            _changeCodeBtn.Text = "Change Code";
        }
    }

    private void RefreshUi()
    {
        bool running = BridgeConfig.IsBridgeRunning;
        _connectBtn.Text = running ? "Disconnect" : "Connect";
        _connectBtn.AccessibleName = _connectBtn.Text;
        _connectBtn.BackColor = running ? Color.FromArgb(220, 38, 38) : Color.FromArgb(22, 163, 74);

        // Show "Run in Background" button whenever connected/running
        _runInBgWrap.Visible = running;
        _trayDisconnectItem.Enabled = running;

        var status = BridgeConfig.ConnectionStatus;
        bool controlling = running && BridgeConfig.IsAgentControlling;
        _statusBadge.Text = controlling ? "Agent Controlling" : status;
        var trayText = controlling
            ? "Custroll — AGENT CONTROLLING"
            : running ? $"Custroll ({status})" : "Custroll — Disconnected";
        _trayIcon.Text = trayText.Length <= 63 ? trayText : trayText[..60] + "...";
        _statusBadge.ForeColor = controlling
            ? Color.FromArgb(248, 113, 113)
            : status.StartsWith("Connected", StringComparison.OrdinalIgnoreCase)
                ? Color.FromArgb(74, 222, 128)
                : status.StartsWith("Connecting", StringComparison.OrdinalIgnoreCase) || status.StartsWith("Reconnecting", StringComparison.OrdinalIgnoreCase)
                    ? Color.FromArgb(250, 204, 21)
                    : Color.FromArgb(148, 163, 184);

        if (!string.IsNullOrWhiteSpace(BridgeConfig.HotkeyRegistrationError))
        {
            _hotkeyErrorBannerBtn.Text = BridgeConfig.HotkeyRegistrationError;
            _hotkeyErrorBannerWrap.Visible = true;
        }
        else
        {
            _hotkeyErrorBannerWrap.Visible = false;
        }

        if (controlling)
        {
            var hotkey = BridgeConfig.GetStopHotkey();
            var detail = string.IsNullOrWhiteSpace(BridgeConfig.ActiveControlSummary)
                ? "Agent Is Controlling This PC"
                : $"Agent Controlling: {BridgeConfig.ActiveControlSummary}";
            _agentActiveBannerBtn.Text = $"{detail} — Stop ({hotkey})";
            _agentActiveBannerWrap.Visible = true;
            ShowOrUpdateControlOverlay(BridgeConfig.ActiveControlSummary);
        }
        else
        {
            _agentActiveBannerWrap.Visible = false;
            HideControlOverlay();
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        UnregisterGlobalStopHotkey();
        if (_controlOverlay != null && !_controlOverlay.IsDisposed)
        {
            _controlOverlay.Close();
            _controlOverlay.Dispose();
        }
        _bgUpdateTimer.Stop();
        _bgUpdateTimer.Dispose();
        CallManager.OnIncomingCallAlert = null;
        TwoFactorManager.OnTwoFactorRequest = null;
        TwoFactorManager.OnTwoFactorCancelled = null;
        BridgeConfig.OnServerUpdated = null;
        BridgeConfig.RemoveListener(_uiListener);
        _wsClient.Dispose();
        _controller.Dispose();
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        base.OnFormClosing(e);
    }
}
