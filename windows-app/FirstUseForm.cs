using System.Diagnostics;
using System.Drawing;
using Microsoft.Win32;

namespace Custroll.Windows;

/// <summary>
/// First-use introduction window for Custroll for Windows.
/// Introduces the app and default-on Two-Factor Authentication, prompts for the user's
/// self-hosted server URL only if not already configured, and checks Windows notification
/// activation before asking the user to enable anything.
/// </summary>
public sealed class FirstUseForm : Form
{
    public TextBox IntroTextBox { get; }
    public TextBox ServerUrlTextBox { get; }
    public TextBox PairingSecretTextBox { get; }
    public Button OpenNotificationsButton { get; }
    public Button GetStartedButton { get; }

    public FirstUseForm(bool? forceNotificationsDisabled = null, bool? forceShowServerUrl = null)
    {
        Text = "Welcome to Custroll";
        bool notificationsEnabled = forceNotificationsDisabled.HasValue
            ? !forceNotificationsDisabled.Value
            : AreWindowsNotificationsEnabled();
        bool needsServerUrl = forceShowServerUrl ?? string.IsNullOrWhiteSpace(BridgeConfig.GetServerUrl());

        int baseHeight = 360 + (needsServerUrl ? 132 : 0) + (notificationsEnabled ? 0 : 48);
        Size = new Size(500, baseHeight);
        MinimumSize = new Size(450, 340);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(11, 17, 32);
        ForeColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 10f);

        var root = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20)
        };

        var lines = new List<string>
        {
            "Welcome to Custroll for Windows.",
            "",
            "Custroll lets your AI agent control your Windows PC using a private 8-character pairing code.",
            "",
            "Security by Default:",
            "Two-Factor Authentication is enabled by default so no one can access your PC without your approval. You can disable it anytime in Settings.",
            "",
            $"Emergency Stop ({BridgeConfig.GetStopHotkey()}):",
            $"Press {BridgeConfig.GetStopHotkey()} anytime from any app to immediately disconnect an AI agent. You can change your emergency stop hotkey anytime in Settings.",
            "",
            "Quick Start:",
            "1. Enter your self-hosted Custroll server URL (or configure it anytime in Settings).",
            "2. Click Connect on the main screen.",
            "3. Copy your Agent Prompt and give it to your AI agent."
        };
        if (!notificationsEnabled)
        {
            lines.Add("");
            lines.Add("Recommended Setting Needed:");
            lines.Add("Windows notifications appear to be turned off. Enable notifications so you receive immediate Two-Factor Authentication login alerts.");
        }

        IntroTextBox = new TextBox
        {
            AccessibleName = "Custroll Introduction",
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 10f),
            Text = string.Join(Environment.NewLine, lines)
        };

        var serverPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 128,
            Padding = new Padding(0, 10, 0, 0),
            Visible = needsServerUrl
        };

        var serverLabel = new Label
        {
            Text = "Server URL (e.g. https://bridge.example.com)",
            AutoSize = true,
            ForeColor = Color.FromArgb(203, 213, 225),
            Location = new Point(0, 10)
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
            Location = new Point(0, 34),
            Height = 28,
            Visible = needsServerUrl
        };

        var pairLabel = new Label
        {
            Text = "Server Pairing Secret (from setup.sh)",
            AutoSize = true,
            ForeColor = Color.FromArgb(203, 213, 225),
            Location = new Point(0, 68)
        };

        PairingSecretTextBox = new TextBox
        {
            AccessibleName = "Pairing Secret",
            PlaceholderText = "Server pairing secret",
            UseSystemPasswordChar = true,
            Text = BridgeConfig.GetPairingSecret(),
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 10f),
            Location = new Point(0, 92),
            Height = 28,
            Visible = needsServerUrl
        };

        serverPanel.Controls.Add(serverLabel);
        serverPanel.Controls.Add(ServerUrlTextBox);
        serverPanel.Controls.Add(pairLabel);
        serverPanel.Controls.Add(PairingSecretTextBox);
        serverPanel.Resize += (_, _) =>
        {
            ServerUrlTextBox.Width = serverPanel.Width;
            PairingSecretTextBox.Width = serverPanel.Width;
        };

        var actionPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = notificationsEnabled ? 54 : 102,
            Padding = new Padding(0, 12, 0, 0)
        };

        OpenNotificationsButton = new Button
        {
            Text = "Open Windows Notification Settings",
            AccessibleName = "Open Windows Notification Settings",
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Height = 38,
            Location = new Point(0, 12),
            Cursor = Cursors.Hand,
            Visible = !notificationsEnabled
        };
        OpenNotificationsButton.FlatAppearance.BorderSize = 0;
        OpenNotificationsButton.Click += (_, _) =>
        {
            try
            {
                Process.Start(new ProcessStartInfo("ms-settings:notifications") { UseShellExecute = true });
            }
            catch { }
        };

        GetStartedButton = new Button
        {
            Text = "Get Started",
            AccessibleName = "Get Started",
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(22, 163, 74),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            Height = 40,
            Location = new Point(0, notificationsEnabled ? 12 : 58),
            Cursor = Cursors.Hand,
            DialogResult = DialogResult.OK
        };
        GetStartedButton.FlatAppearance.BorderSize = 0;
        GetStartedButton.Click += (_, _) =>
        {
            var typedUrl = ServerUrlTextBox.Text.Trim();
            var typedPair = PairingSecretTextBox.Text.Trim();
            if (!string.IsNullOrWhiteSpace(typedUrl))
            {
                BridgeConfig.SetServerUrl(typedUrl);
            }
            if (!string.IsNullOrWhiteSpace(typedPair))
            {
                BridgeConfig.SetPairingSecret(typedPair);
            }
            BridgeConfig.SetSetupDone(true);
            DialogResult = DialogResult.OK;
            Close();
        };

        actionPanel.Controls.Add(OpenNotificationsButton);
        actionPanel.Controls.Add(GetStartedButton);
        actionPanel.Resize += (_, _) =>
        {
            OpenNotificationsButton.Width = actionPanel.Width;
            GetStartedButton.Width = actionPanel.Width;
        };

        root.Controls.Add(IntroTextBox);
        root.Controls.Add(serverPanel);
        root.Controls.Add(actionPanel);
        Controls.Add(root);

        AcceptButton = GetStartedButton;

        Shown += (_, _) =>
        {
            if (needsServerUrl)
            {
                ServerUrlTextBox.Focus();
            }
            else
            {
                IntroTextBox.Focus();
                IntroTextBox.SelectionStart = 0;
                IntroTextBox.SelectionLength = 0;
            }
        };
    }

    public static bool AreWindowsNotificationsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\PushNotifications");
            if (key == null) return true;
            var val = key.GetValue("ToastEnabled");
            if (val is int intVal) return intVal != 0;
            return true;
        }
        catch
        {
            return true;
        }
    }
}
