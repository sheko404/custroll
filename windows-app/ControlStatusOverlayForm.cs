using System.Drawing;

namespace Custroll.Windows;

/// <summary>
/// Persistent, non-focus-stealing always-on-top indicator shown on Windows whenever an AI agent
/// is actively controlling the PC, with a one-click Emergency Stop button and hotkey reminder.
/// </summary>
public sealed class ControlStatusOverlayForm : Form
{
    private readonly Label _statusLabel;
    private readonly Button _stopBtn;

    public ControlStatusOverlayForm(Action onEmergencyStop)
    {
        Text = "Custroll — Agent Active";
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        Size = new Size(370, 44);
        BackColor = Color.FromArgb(185, 28, 28);
        ForeColor = Color.White;
        Padding = new Padding(12, 6, 8, 6);

        _statusLabel = new Label
        {
            Text = "Agent Controlling PC",
            AccessibleName = "Agent Controlling Status",
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            AutoSize = false,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };

        _stopBtn = new Button
        {
            Text = "Stop",
            AccessibleName = "Emergency Stop Agent Control",
            Dock = DockStyle.Right,
            Width = 68,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _stopBtn.FlatAppearance.BorderSize = 0;
        _stopBtn.Click += (_, _) => onEmergencyStop();

        Controls.Add(_statusLabel);
        Controls.Add(_stopBtn);
        PositionTopRight();
    }

    protected override bool ShowWithoutActivation => true;

    protected override CreateParams CreateParams
    {
        get
        {
            const int WS_EX_NOACTIVATE = 0x08000000;
            const int WS_EX_TOOLWINDOW = 0x00000080;
            const int WS_EX_TOPMOST = 0x00000008;
            var cp = base.CreateParams;
            cp.ExStyle |= WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST;
            return cp;
        }
    }

    public void UpdateIndicator(string summary, string hotkeyText)
    {
        var detail = string.IsNullOrWhiteSpace(summary) ? "Agent Controlling PC" : $"Agent Controlling: {summary}";
        _statusLabel.Text = $"{detail}  ({hotkeyText})";
        PositionTopRight();
    }

    private void PositionTopRight()
    {
        var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 720);
        Location = new Point(Math.Max(area.Left + 8, area.Right - Width - 16), area.Top + 12);
    }
}
