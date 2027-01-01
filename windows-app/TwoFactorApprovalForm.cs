using System.Drawing;

namespace Custroll.Windows;

/// <summary>
/// Accessible Two-Factor Authentication login approval dialog for Windows.
/// Displays all login details inside a read-only multi-line TextBox followed by the four options:
/// Allow Once, Allow Always, Allow for a Certain Time (opens AllowDurationDialog), and Deny.
/// </summary>
public sealed class TwoFactorApprovalForm : Form
{
    private readonly TwoFactorRequest _request;
    private readonly TextBox _detailsBox;
    private readonly System.Windows.Forms.Timer _countdownTimer;
    private readonly Action<string> _cancelListener;

    private bool _decisionSubmitted;

    public TextBox DetailsTextBox => _detailsBox;
    public Button AllowOnceButton { get; }
    public Button AllowAlwaysButton { get; }
    public Button AllowForTimeButton { get; }
    public Button DenyButton { get; }

    public TwoFactorApprovalForm(TwoFactorRequest request)
    {
        _request = request;

        Text = "Someone is trying to log in";
        Size = new Size(490, 480);
        MinimumSize = new Size(440, 440);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        BackColor = Color.FromArgb(11, 17, 32);
        ForeColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 10f);

        var root = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20)
        };

        var localTime = DateTimeOffset.FromUnixTimeSeconds(request.TimestampSec).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
        _detailsBox = new TextBox
        {
            AccessibleName = "Login Details",
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 10.5f),
            Text = BuildDetailsText(request, localTime)
        };

        var buttonsPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 204,
            Padding = new Padding(0, 14, 0, 0)
        };

        AllowOnceButton = MakeActionButton("Allow Once", Color.FromArgb(22, 163, 74), Color.White);
        AllowOnceButton.AccessibleName = "Allow Once";
        AllowOnceButton.Location = new Point(0, 14);
        AllowOnceButton.Click += async (_, _) => await SubmitAndCloseAsync("allow_once");

        AllowAlwaysButton = MakeActionButton("Allow Always", Color.FromArgb(37, 99, 235), Color.White);
        AllowAlwaysButton.AccessibleName = "Allow Always";
        AllowAlwaysButton.Location = new Point(0, 62);
        AllowAlwaysButton.Click += async (_, _) => await SubmitAndCloseAsync("allow_always");

        AllowForTimeButton = MakeActionButton("Allow for a Certain Time", Color.FromArgb(2, 132, 199), Color.White);
        AllowForTimeButton.AccessibleName = "Allow for a Certain Time";
        AllowForTimeButton.Location = new Point(0, 110);
        AllowForTimeButton.Click += async (_, _) => await OpenDurationDialogAsync();

        DenyButton = MakeActionButton("Deny", Color.FromArgb(220, 38, 38), Color.White);
        DenyButton.AccessibleName = "Deny";
        DenyButton.Location = new Point(0, 158);
        DenyButton.Click += async (_, _) => await SubmitAndCloseAsync("deny");

        buttonsPanel.Controls.Add(AllowOnceButton);
        buttonsPanel.Controls.Add(AllowAlwaysButton);
        buttonsPanel.Controls.Add(AllowForTimeButton);
        buttonsPanel.Controls.Add(DenyButton);
        buttonsPanel.Resize += (_, _) =>
        {
            int w = buttonsPanel.Width;
            AllowOnceButton.Width = w;
            AllowAlwaysButton.Width = w;
            AllowForTimeButton.Width = w;
            DenyButton.Width = w;
        };

        root.Controls.Add(_detailsBox);
        root.Controls.Add(buttonsPanel);
        Controls.Add(root);

        _countdownTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _countdownTimer.Tick += (_, _) =>
        {
            int rem = _request.RemainingSeconds();
            if (rem <= 0)
            {
                _countdownTimer.Stop();
                _decisionSubmitted = true;
                Close();
            }
            else
            {
                Text = $"Someone is trying to log in ({rem}s)";
            }
        };
        _countdownTimer.Start();

        _cancelListener = cid =>
        {
            if (string.IsNullOrEmpty(cid) || cid == _request.ChallengeId)
            {
                if (IsHandleCreated && !IsDisposed)
                {
                    BeginInvoke(() =>
                    {
                        _decisionSubmitted = true;
                        Close();
                    });
                }
            }
        };
        TwoFactorManager.OnTwoFactorCancelled += _cancelListener;

        Shown += (_, _) =>
        {
            _detailsBox.Focus();
            _detailsBox.SelectionStart = 0;
            _detailsBox.SelectionLength = 0;
        };
    }

    private static string BuildDetailsText(TwoFactorRequest req, string localTime)
    {
        return string.Join(Environment.NewLine, new[]
        {
            "Someone is trying to log in using your Custroll code.",
            "",
            $"Agent: {req.AgentName}",
            $"User-Agent: {req.UserAgent}",
            $"IP Address: {req.ClientIp}",
            $"Location: {req.Location}",
            $"Request: {req.Endpoint}",
            $"Time: {localTime}"
        });
    }

    private async Task OpenDurationDialogAsync()
    {
        using var dlg = new AllowDurationDialog();
        var res = dlg.ShowDialog(this);
        if (res == DialogResult.OK)
        {
            await SubmitAndCloseAsync("allow_for", dlg.SelectedValue, dlg.SelectedUnitKey);
        }
        // If user clicked Deny / closed the sub-dialog, return cleanly to this window with all main options intact.
    }

    private async Task SubmitAndCloseAsync(string decision, int? durationValue = null, string durationUnit = "")
    {
        if (_decisionSubmitted) return;
        _decisionSubmitted = true;
        AllowOnceButton.Enabled = false;
        AllowAlwaysButton.Enabled = false;
        AllowForTimeButton.Enabled = false;
        DenyButton.Enabled = false;

        await TwoFactorManager.SubmitDecisionAsync(_request.ChallengeId, decision, durationValue, durationUnit);
        if (!IsDisposed) Close();
    }

    private static Button MakeActionButton(string text, Color bg, Color fg)
    {
        var btn = new Button
        {
            Text = text,
            FlatStyle = FlatStyle.Flat,
            BackColor = bg,
            ForeColor = fg,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            Height = 40,
            Cursor = Cursors.Hand
        };
        btn.FlatAppearance.BorderSize = 0;
        return btn;
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _countdownTimer.Stop();
        _countdownTimer.Dispose();
        TwoFactorManager.OnTwoFactorCancelled -= _cancelListener;
        base.OnFormClosed(e);
    }
}
