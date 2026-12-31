using System.Drawing;

namespace Custroll.Windows;

public sealed class IncomingCallForm : Form
{
    private readonly Label _statusLabel;
    private readonly Label _callerLabel;
    private readonly Label _subtitleLabel;
    private readonly Panel _ringingPanel;
    private readonly Panel _activePanel;
    private readonly Button _answerBtn;
    private readonly Button _declineBtn;
    private readonly Button _replayBtn;
    private readonly Button _hangUpBtn;
    private readonly Action<CallSession?> _listener;

    public IncomingCallForm()
    {
        Text = "Custroll — Incoming Agent Call";
        Size = new Size(440, 360);
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = true;
        TopMost = true;
        KeyPreview = true;
        BackColor = Color.FromArgb(11, 17, 32);
        ForeColor = Color.FromArgb(248, 250, 252);

        _statusLabel = new Label
        {
            Text = "INCOMING AGENT CALL",
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(56, 189, 248),
            TextAlign = ContentAlignment.MiddleCenter,
            Dock = DockStyle.Top,
            Height = 40,
            Padding = new Padding(0, 14, 0, 0)
        };

        _callerLabel = new Label
        {
            Text = "Custroll AI Agent",
            Font = new Font("Segoe UI", 22f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252),
            TextAlign = ContentAlignment.MiddleCenter,
            Dock = DockStyle.Top,
            Height = 56
        };

        _subtitleLabel = new Label
        {
            Text = "Click Answer to hear your agent's message",
            Font = new Font("Segoe UI", 11f, FontStyle.Regular),
            ForeColor = Color.FromArgb(148, 163, 184),
            TextAlign = ContentAlignment.TopCenter,
            Dock = DockStyle.Fill,
            Padding = new Padding(20, 8, 20, 10)
        };

        _ringingPanel = new Panel { Dock = DockStyle.Bottom, Height = 88, Padding = new Padding(24, 10, 24, 20) };
        _declineBtn = MakeRoundButton("Decline", Color.FromArgb(220, 38, 38), Color.White);
        _declineBtn.AccessibleName = "Decline Call";
        _declineBtn.Dock = DockStyle.Left;
        _declineBtn.Width = 175;
        _declineBtn.Click += (_, _) => { CallManager.DeclineCall(); Hide(); };

        _answerBtn = MakeRoundButton("Answer", Color.FromArgb(22, 163, 74), Color.White);
        _answerBtn.AccessibleName = "Answer Call";
        _answerBtn.Dock = DockStyle.Right;
        _answerBtn.Width = 175;
        _answerBtn.Click += (_, _) => CallManager.AnswerCall();

        _ringingPanel.Controls.Add(_declineBtn);
        _ringingPanel.Controls.Add(_answerBtn);

        _activePanel = new Panel { Dock = DockStyle.Bottom, Height = 88, Padding = new Padding(24, 10, 24, 20), Visible = false };
        _replayBtn = MakeRoundButton("Replay", Color.FromArgb(56, 189, 248), Color.FromArgb(11, 17, 32));
        _replayBtn.AccessibleName = "Replay Agent Audio";
        _replayBtn.Dock = DockStyle.Left;
        _replayBtn.Width = 175;
        _replayBtn.Click += (_, _) => CallManager.ReplayCurrentAudio();

        _hangUpBtn = MakeRoundButton("Hang Up", Color.FromArgb(220, 38, 38), Color.White);
        _hangUpBtn.AccessibleName = "Hang Up Call";
        _hangUpBtn.Dock = DockStyle.Right;
        _hangUpBtn.Width = 175;
        _hangUpBtn.Click += (_, _) => { CallManager.HangUpCall(); Hide(); };

        _activePanel.Controls.Add(_replayBtn);
        _activePanel.Controls.Add(_hangUpBtn);

        Controls.Add(_subtitleLabel);
        Controls.Add(_callerLabel);
        Controls.Add(_statusLabel);
        Controls.Add(_ringingPanel);
        Controls.Add(_activePanel);

        _listener = _ => RefreshState();
        CallManager.AddListener(_listener);

        // Accessible keyboard shortcuts (Enter = Answer, Esc = Decline/Hang Up, R = Replay)
        KeyDown += (_, e) =>
        {
            var s = CallManager.GetActiveSession();
            if (s == null || s.IsTerminal()) return;
            var phase = s.CurrentPhase();
            if (e.KeyCode == Keys.Enter && phase == CallPhase.Ringing)
            {
                e.Handled = true;
                CallManager.AnswerCall();
            }
            else if (e.KeyCode == Keys.Escape)
            {
                e.Handled = true;
                if (phase == CallPhase.Ringing) CallManager.DeclineCall();
                else CallManager.HangUpCall();
                Hide();
            }
            else if (e.KeyCode == Keys.R && phase is CallPhase.Answered or CallPhase.Playing)
            {
                e.Handled = true;
                CallManager.ReplayCurrentAudio();
            }
        };
    }

    private static Button MakeRoundButton(string text, Color bg, Color fg)
    {
        var b = new Button
        {
            Text = text,
            BackColor = bg,
            ForeColor = fg,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        b.FlatAppearance.BorderSize = 0;
        return b;
    }

    public void RefreshState()
    {
        if (InvokeRequired)
        {
            BeginInvoke(RefreshState);
            return;
        }
        var s = CallManager.GetActiveSession();
        if (s == null || s.IsTerminal())
        {
            if (Visible) Hide();
            return;
        }

        _callerLabel.Text = s.Spec.CallerName;
        var phase = s.CurrentPhase();
        if (phase == CallPhase.Ringing)
        {
            _statusLabel.Text = "INCOMING AGENT CALL";
            _subtitleLabel.Text = "Click Answer to hear your agent";
            _ringingPanel.Visible = true;
            _activePanel.Visible = false;
        }
        else if (phase is CallPhase.Answered or CallPhase.Playing)
        {
            _statusLabel.Text = "CONNECTED • PLAYING AUDIO";
            _subtitleLabel.Text = string.IsNullOrWhiteSpace(s.Spec.Message)
                ? "Playing audio message from agent..."
                : s.Spec.Message;
            _ringingPanel.Visible = false;
            _activePanel.Visible = true;
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            CallManager.HangUpCall();
            Hide();
            return;
        }
        CallManager.RemoveListener(_listener);
        base.OnFormClosing(e);
    }
}
