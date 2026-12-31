using System.Drawing;

namespace Custroll.Windows;

/// <summary>
/// Separate modal dialog opened when the user chooses "Allow for a Certain Time".
/// Contains only the duration TextBox, unit ComboBox (Minutes/Hours/Days/Weeks),
/// and two buttons: Allow and Deny (Deny cancels only this sub-dialog and returns to the main options).
/// </summary>
public sealed class AllowDurationDialog : Form
{
    public TextBox DurationTextBox { get; }
    public ComboBox DurationUnitComboBox { get; }
    public Button AllowButton { get; }
    public Button DenyButton { get; }

    public int SelectedValue { get; private set; }
    public string SelectedUnitKey { get; private set; } = "minutes";

    public AllowDurationDialog()
    {
        Text = "Allow for a Certain Time";
        Size = new Size(390, 200);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        TopMost = true;
        BackColor = Color.FromArgb(11, 17, 32);
        ForeColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 10f);

        var root = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20)
        };

        DurationTextBox = new TextBox
        {
            Text = "30",
            AccessibleName = "Duration amount",
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 11f),
            Location = new Point(0, 14),
            Size = new Size(155, 30),
            MaxLength = 5
        };

        DurationUnitComboBox = new ComboBox
        {
            AccessibleName = "Duration unit",
            DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(248, 250, 252),
            Font = new Font("Segoe UI", 11f),
            Location = new Point(168, 14),
            Size = new Size(162, 30)
        };
        DurationUnitComboBox.Items.AddRange(TwoFactorDurationValidator.Units);
        DurationUnitComboBox.SelectedIndex = 0;

        AllowButton = new Button
        {
            Text = "Allow",
            AccessibleName = "Allow",
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(22, 163, 74),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            Location = new Point(0, 74),
            Size = new Size(158, 38),
            Cursor = Cursors.Hand
        };
        AllowButton.FlatAppearance.BorderSize = 0;
        AllowButton.Click += (_, _) =>
        {
            var unit = DurationUnitComboBox.SelectedItem?.ToString() ?? "Minutes";
            var check = TwoFactorDurationValidator.Validate(DurationTextBox.Text, unit);
            if (!check.Valid)
            {
                MessageBox.Show(this, check.Error, "Invalid Duration", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                DurationTextBox.Focus();
                DurationTextBox.SelectAll();
                return;
            }
            SelectedValue = check.Value;
            SelectedUnitKey = check.UnitKey;
            DialogResult = DialogResult.OK;
            Close();
        };

        DenyButton = new Button
        {
            Text = "Deny",
            AccessibleName = "Deny",
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(220, 38, 38),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            Location = new Point(172, 74),
            Size = new Size(158, 38),
            Cursor = Cursors.Hand,
            DialogResult = DialogResult.Cancel
        };
        DenyButton.FlatAppearance.BorderSize = 0;
        DenyButton.Click += (_, _) =>
        {
            DialogResult = DialogResult.Cancel;
            Close();
        };

        var body = new Panel { Dock = DockStyle.Fill };
        body.Controls.Add(DurationTextBox);
        body.Controls.Add(DurationUnitComboBox);
        body.Controls.Add(AllowButton);
        body.Controls.Add(DenyButton);

        root.Controls.Add(body);
        Controls.Add(root);

        AcceptButton = AllowButton;
        CancelButton = DenyButton;

        Shown += (_, _) =>
        {
            DurationTextBox.Focus();
            DurationTextBox.SelectAll();
        };
    }
}
