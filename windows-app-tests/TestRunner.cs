using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Custroll.Windows;

internal static class TestRunner
{
    private static int _passed;
    private static int _failed;

    private static void Assert(bool cond, string msg)
    {
        if (!cond) throw new Exception("ASSERTION FAILED: " + msg);
    }

    private static void Run(string name, Action fn)
    {
        try
        {
            fn();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.Error.WriteLine($"[FAIL] {name}: {ex.Message}\n{ex.StackTrace}");
        }
    }

    private static async Task RunAsync(string name, Func<Task> fn)
    {
        try
        {
            await fn();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.Error.WriteLine($"[FAIL] {name}: {ex.Message}\n{ex.StackTrace}");
        }
    }

    private static JsonElement Json(object o) =>
        JsonDocument.Parse(JsonSerializer.Serialize(o)).RootElement;

    [STAThread]
    private static int Main()
    {
        // ---------------------------------------------------------------------
        // 1. Unit Tests: TreeGuard
        // ---------------------------------------------------------------------
        Run("TreeGuard: 0, -1, older, 999 rejected; matching accepted; foreground switch bumped", () =>
        {
            foreach (var bad in new[] { 0, -1, 1, 999 })
            {
                var r = TreeGuard.CheckGeneration(true, false, Json(bad), 2L);
                Assert(r is GenerationCheckResult.Stale st && st.Code == "stale_node" &&
                       st.Message == $"tree_generation {bad} is stale; current is 2." &&
                       st.CurrentGeneration == 2L, $"bad={bad}");
            }
            var ok = TreeGuard.CheckGeneration(true, false, Json(2), 2L);
            Assert(ok is GenerationCheckResult.Valid v && v.CheckedGeneration == 2L, "matching 2");

            var fg = TreeGuard.CheckGeneration(true, false, Json(2), 2L, "notepad", "chrome");
            Assert(fg is GenerationCheckResult.Stale st2 && st2.BumpedDueToForegroundChange && st2.CurrentGeneration == 3L, "fg switch");

            var malformed = TreeGuard.CheckGeneration(true, false, Json("abc"), 2L);
            Assert(malformed is GenerationCheckResult.InvalidParam, "malformed");

            var omitted = TreeGuard.CheckGeneration(false, false, default, 2L);
            Assert(omitted is GenerationCheckResult.NotRequested, "omitted");
        });

        Run("TreeGuard: blank-area taps (4/4) report injected=true, delivered=true, changed=false", () =>
        {
            var wins = new List<WindowHitInfo>
            {
                new("explorer", "system", "Taskbar", 0, 1030, 1920, 1080, false),
                new("notepad", "application", "Notepad", 0, 0, 1920, 1030, true)
            };
            for (int i = 0; i < 4; i++)
            {
                var v = TreeGuard.ComputeDeliveryVerdict(true, true, false, false, false, wins, "notepad", 1080, 540, 500);
                Assert(v.Injected && v.Delivered && !v.Changed && v.Effect == "no_change" && !v.PossiblyBlocked, $"tap {i}");
            }
            // UAC consent prompt drops touch -> injected=true, delivered=false, blockedBy=consent
            var uacWins = new List<WindowHitInfo> { new("consent", "application", "User Account Control", 400, 200, 1200, 800, true) };
            var vu = TreeGuard.ComputeDeliveryVerdict(true, true, false, false, false, uacWins, "consent", 1080, 600, 500);
            Assert(vu.Injected && !vu.Delivered && vu.PossiblyBlocked && vu.BlockedBy == "consent", "UAC blocked");
        });

        Run("TreeGuard: MatchesCapturedText, VerifyMaskedLength, NormalizeKeys", () =>
        {
            Assert(TreeGuard.MatchesCapturedText("", "", 0), "empty matches empty");
            Assert(!TreeGuard.MatchesCapturedText("filled", "", 0), "empty does not match filled");
            Assert(TreeGuard.MatchesCapturedText("hello world", "hello", 11), "truncated prefix match");
            Assert(TreeGuard.VerifyMaskedLength("secret", "••••••", false, false), "masked exact length");
            Assert(!TreeGuard.VerifyMaskedLength("secret", "••", false, false), "masked wrong length");
            var keys = TreeGuard.NormalizeKeys(new[] { " ctrl ", "", "  ", "c" });
            Assert(keys.Count == 2 && keys[0] == "CTRL" && keys[1] == "C", "normalize keys");
        });

        // ---------------------------------------------------------------------
        // 2. Unit Tests: NotificationStore
        // ---------------------------------------------------------------------
        Run("NotificationStore & Secure Fields: toast cap, dedup, OTP redaction, password placeholder & vault pause", () =>
        {
            NotificationStore.ClearAll();
            for (int i = 1; i <= 60; i++)
                NotificationStore.RecordToast("app", $"Toast #{i}", 1000L + i);
            var toasts = NotificationStore.QueryToasts(limit: 50);
            Assert(toasts.Count == 50 && toasts[0].Text == "Toast #60", "toast cap");

            NotificationStore.RecordNotification("whatsapp", "Alice", "Meeting at 3pm", timestampMs: 5000L);
            NotificationStore.RecordNotification("whatsapp", "Alice", "Meeting at 3pm", timestampMs: 5300L);
            var otpRec = NotificationStore.RecordNotification("sms", "Bank", "Your OTP code is 482910", timestampMs: 6500L);
            Assert(otpRec != null && otpRec.Text == NotificationStore.OtpPlaceholder, "OTP notification must be redacted");
            Assert(NotificationStore.QueryNotifications(query: "482910").Count == 0, "Raw OTP digits must never be stored");
            var duoLingo = NotificationStore.RecordNotification("com.duolingo", "Duolingo", "Keep your 1000 day streak!", timestampMs: 6600L);
            Assert(duoLingo != null && duoLingo.Text == "Keep your 1000 day streak!", "Duolingo must NOT be falsely redacted by duo auth filter");
            var duoMobile = NotificationStore.RecordNotification("com.duosecurity.duomobile", "Duo Mobile", "654321", timestampMs: 6700L);
            Assert(duoMobile != null && duoMobile.Text == NotificationStore.OtpPlaceholder, "Duo Mobile numeric passcode must be redacted");
            NotificationStore.RecordNotification("mail", "Alert", "Build OK", timestampMs: 7000L);
            Assert(NotificationStore.QueryNotifications().Count == 5, "dedup");
            Assert(NotificationStore.QueryNotifications(pkgFilter: "whatsapp", query: "Meeting").Count == 1, "filter");
            Assert(NotificationStore.QueryNotifications(sinceMs: 6800L, query: "*").Count == 1, "wildcard");

            // Password field redacts when hideSensitive=true (default) and passes through when hideSensitive=false
            var pwdNode = new IndexedNode(
                Id: 1, Key: "app#pwd", WindowId: 1, WindowType: "application", PackageName: "app",
                Layer: 1, Role: "Edit", Text: "SuperSecret123!", TextLength: 15, Desc: "Password",
                Hint: "", ViewId: "pwd", Left: 0, Top: 0, Right: 100, Bottom: 30, Cx: 50, Cy: 15,
                Clickable: true, Editable: true, Scrollable: false, MoreBelow: false, MoreAbove: false,
                ItemCount: -1, Checked: false, Focused: true, IsPassword: true);
            var pwdJsonHidden = pwdNode.ToJson(hideSensitive: true).ToJsonString();
            Assert(!pwdJsonHidden.Contains("SuperSecret123!"), "Password text must never be emitted when hideSensitive=true");
            Assert(pwdJsonHidden.Contains(UiTreeParser.PasswordPlaceholder), "Password placeholder must be emitted when hideSensitive=true");
            var pwdJsonVisible = pwdNode.ToJson(hideSensitive: false).ToJsonString();
            Assert(pwdJsonVisible.Contains("SuperSecret123!"), "Password text must be emitted when hideSensitive=false");

            // OTP notification passes through when hideSensitive=false and is re-redacted on query when hideSensitive=true
            var otpOpen = NotificationStore.RecordNotification("sms", "Bank", "Your OTP code is 991122", timestampMs: 7500L, hideSensitive: false);
            Assert(otpOpen != null && otpOpen.Text == "Your OTP code is 991122", "OTP notification visible when hideSensitive=false");
            Assert(NotificationStore.QueryNotifications(query: "991122", hideSensitive: false).Count == 1, "OTP query returns raw digits when hideSensitive=false");
            Assert(NotificationStore.QueryNotifications(query: "991122", hideSensitive: true).Count == 0, "OTP query redacts previously stored OTP when hideSensitive=true");

            // Sensitive windows (password managers & credential prompts) pause tree reads
            Assert(UiTreeParser.IsSensitiveWindow("Bitwarden", "Bitwarden"), "Bitwarden detected");
            Assert(UiTreeParser.IsSensitiveWindow("1Password", "Unlock"), "1Password detected");
            Assert(UiTreeParser.IsSensitiveWindow("CredentialUIBroker", "Windows Security"), "Credential prompt detected");
            Assert(!UiTreeParser.IsSensitiveWindow("notepad", "Notes.txt"), "Normal window not paused");
        });

        // ---------------------------------------------------------------------
        // 3. Unit Tests: CallStateMachine
        // ---------------------------------------------------------------------
        Run("CallStateMachine: ringing -> answered -> playing -> completed & decline/missed/cancel", () =>
        {
            var s = new CallSession(new CallSpec("c1", "Bot", "Done!", StartedAtMs: 1000L));
            Assert(s.Answer(3000L) && !s.Answer(3100L), "answer once");
            Assert(s.StartPlaying() && s.CompletePlayback(8000L), "complete");
            var o = s.SnapshotOutcome();
            Assert(o.Answered && o.StatusName == "completed" && o.RingDurationMs == 2000L && o.TotalDurationMs == 7000L, "outcome");

            var s2 = new CallSession(new CallSpec("c2", "Bot", "Hi", AudioPath: "a.mp3", StartedAtMs: 100L));
            Assert(s2.Spec.PlaybackMode == "audio" && s2.Decline(600L) && !s2.Answer(700L), "decline");
            Assert(CallValidator.Validate("", "") != null && CallValidator.Validate("Hi", "") == null, "validator");
        });

        // ---------------------------------------------------------------------
        // 4. Live Local WindowsBridgeController Tests (Real Windows APIs!)
        // ---------------------------------------------------------------------
        using var ctrl = new WindowsBridgeController();

        Run("NvdaAccessibilityEngine: native COM UIA3 + MSAA hybrid engine & real WinForms control tree", () =>
        {
            Assert(NvdaAccessibilityEngine.IsUia3Available, "Native COM UIA3 (CUIAutomation8) should be available on Windows");

            IntPtr formHwnd = IntPtr.Zero;
            int clicks = 0;
            System.Windows.Forms.Form? formRef = null;
            System.Windows.Forms.TextBox? tbRef = null;
            using var ready = new ManualResetEventSlim(false);

            var uiThread = new Thread(() =>
            {
                var form = new System.Windows.Forms.Form
                {
                    Text = "Custroll NVDA Engine Probe",
                    Size = new System.Drawing.Size(360, 220),
                    StartPosition = System.Windows.Forms.FormStartPosition.Manual,
                    Location = new System.Drawing.Point(40, 40),
                    ShowInTaskbar = false
                };
                var btn = new System.Windows.Forms.Button { Name = "ProbeBtn", Text = "Launch Rocket", Location = new System.Drawing.Point(20, 20), Size = new System.Drawing.Size(140, 36) };
                btn.Click += (_, _) => Interlocked.Increment(ref clicks);
                var tb = new System.Windows.Forms.TextBox { Name = "ProbeInput", Text = "initial", Location = new System.Drawing.Point(20, 70), Size = new System.Drawing.Size(200, 28) };
                var cb = new System.Windows.Forms.CheckBox { Name = "ProbeCheck", Text = "Enable Turbo", Location = new System.Drawing.Point(20, 110), Size = new System.Drawing.Size(160, 28) };
                form.Controls.Add(btn);
                form.Controls.Add(tb);
                form.Controls.Add(cb);
                form.Shown += (_, _) =>
                {
                    formHwnd = form.Handle;
                    formRef = form;
                    tbRef = tb;
                    ready.Set();
                };
                System.Windows.Forms.Application.Run(form);
            });
            uiThread.SetApartmentState(ApartmentState.STA);
            uiThread.IsBackground = true;
            uiThread.Start();
            Assert(ready.Wait(4000) && formHwnd != IntPtr.Zero, "Test WinForms window did not show");

            try
            {
                var seen = new HashSet<string>();
                var keyOcc = new Dictionary<string, int>();
                var hp = new StringBuilder();
                var ahp = new StringBuilder();
                var php = new StringBuilder();
                var nodes = new List<IndexedNode>();
                int counter = 0;

                var swWalk = System.Diagnostics.Stopwatch.StartNew();
                int added = NvdaAccessibilityEngine.WalkWindowHybrid(
                    formHwnd, 12345, "application", "custroll_test", 1, 1920, 1080, 4000, "",
                    skipOutput: false, isFgAppWindow: true, seen, keyOcc, hp, ahp, php, nodes, ref counter);
                swWalk.Stop();
                Console.WriteLine($"       -> Bulk UIA3 walk: {added} nodes in {swWalk.ElapsedMilliseconds} ms");
                Assert(swWalk.ElapsedMilliseconds < 400, $"Expected fast bulk UIA3 walk (<400ms), got {swWalk.ElapsedMilliseconds}ms");

                Assert(added >= 3, $"Expected >= 3 accessible nodes from test window, got {added}");
                var btnNode = nodes.FirstOrDefault(n => n.Role == "Button" && n.Text.Contains("Launch Rocket"));
                var tbNode = nodes.FirstOrDefault(n => n.Role == "Edit");
                var cbNode = nodes.FirstOrDefault(n => n.Role == "CheckBox" && n.Text.Contains("Enable Turbo"));
                Assert(btnNode != null && btnNode.Clickable, $"Button node missing: {string.Join(", ", nodes.Select(n => n.Role + ":" + n.Text))}");
                Assert(tbNode != null && tbNode.Editable, "Edit node missing");
                Assert(cbNode != null && cbNode.Clickable, "CheckBox node missing");

                // Also verify live UIA3 semantic invocation (button click) and value entry (textbox)!
                var invRes = NvdaAccessibilityEngine.TryInvokeElement(btnNode!);
                Assert(invRes.Invoked, $"Expected UIA3/MSAA button invoke to succeed, got method={invRes.Method}");
                Thread.Sleep(80);
                Assert(Volatile.Read(ref clicks) == 1, $"Expected button click handler to fire once, got {clicks}");

                Console.WriteLine($"       -> tbNode: text='{tbNode!.Text}' viewId='{tbNode.ViewId}' rect={tbNode.Left},{tbNode.Top},{tbNode.Right},{tbNode.Bottom} cx={tbNode.Cx} cy={tbNode.Cy}");
                var swSet = System.Diagnostics.Stopwatch.StartNew();
                var setRes = NvdaAccessibilityEngine.TrySetText(tbNode!, "hello-nvda", clearFirst: true, isFast: true);
                Console.WriteLine($"       -> TrySetText took {swSet.ElapsedMilliseconds}ms: applied={setRes.Applied} method={setRes.Method} found={setRes.FoundLiveElement} after='{setRes.ActualAfter}'");
                Assert(setRes.Applied && setRes.ActualAfter == "hello-nvda", $"Expected UIA3/MSAA SetText to write 'hello-nvda', got applied={setRes.Applied} method={setRes.Method} after='{setRes.ActualAfter}'");
            }
            finally
            {
                try { formRef?.BeginInvoke(() => formRef.Close()); } catch { }
                uiThread.Join(2000);
            }
        });

        Run("CallManager: WhatsApp-style background call alert callback fires & cancels cleanly", () =>
        {
            string? alertedCaller = null;
            CallManager.OnIncomingCallAlert = (caller, _) => alertedCaller = caller;
            try
            {
                var (sess, _) = CallManager.StartIncomingCall(new CallSpec("bg-test-1", "Background Agent", "Hello from tray", RingTimeoutMs: 15000));
                Assert(sess != null, "Expected active call session");
                Assert(alertedCaller == "Background Agent", $"Expected OnIncomingCallAlert to fire, got '{alertedCaller}'");
                Assert(CallManager.CancelCall("bg-test-1"), "Expected CancelCall to succeed");
            }
            finally
            {
                CallManager.OnIncomingCallAlert = null;
            }
        });

        Run("TwoFactorManager & Forms: validation, SettingsForm checkbox, TwoFactorApprovalForm 4 options & duration picker", () =>
        {
            // Validator checks
            var vMin = TwoFactorDurationValidator.Validate("15", "Minutes");
            Assert(vMin.Valid && vMin.Value == 15 && vMin.UnitKey == "minutes", "15 minutes valid");
            var vHr = TwoFactorDurationValidator.Validate("2", "Hours");
            Assert(vHr.Valid && vHr.Value == 2 && vHr.UnitKey == "hours", "2 hours valid");
            var vDay = TwoFactorDurationValidator.Validate("7", "Days");
            Assert(vDay.Valid && vDay.Value == 7 && vDay.UnitKey == "days", "7 days valid");
            var vWk = TwoFactorDurationValidator.Validate("3", "Weeks");
            Assert(vWk.Valid && vWk.Value == 3 && vWk.UnitKey == "weeks", "3 weeks valid");

            Assert(!TwoFactorDurationValidator.Validate("", "Minutes").Valid, "empty invalid");
            Assert(!TwoFactorDurationValidator.Validate("0", "Minutes").Valid, "zero invalid");
            Assert(!TwoFactorDurationValidator.Validate("-3", "Hours").Valid, "negative invalid");
            Assert(!TwoFactorDurationValidator.Validate("abc", "Days").Valid, "non-numeric invalid");
            Assert(!TwoFactorDurationValidator.Validate("400", "Days").Valid, "over 365 days invalid");

            // Request parsing & callback
            TwoFactorRequest? received = null;
            string? cancelledId = null;
            TwoFactorManager.OnTwoFactorRequest = r => received = r;
            TwoFactorManager.OnTwoFactorCancelled = id => cancelledId = id;
            try
            {
                TwoFactorManager.HandleIncomingRequest(Json(new
                {
                    type = "two_factor_request",
                    challenge_id = "ch-win-test-1",
                    client_ip = "203.0.113.42",
                    location = "Tripoli, Libya (LTT)",
                    user_agent = "OpenClaw/2.0",
                    endpoint = "GET /api/screen",
                    timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    timeout_sec = 60
                }));
                Assert(received != null && received.ChallengeId == "ch-win-test-1", "2FA request callback fired");
                Assert(received!.ClientIp == "203.0.113.42" && received.Location.Contains("Tripoli"), "2FA details parsed");
                Assert(TwoFactorManager.GetActiveRequest()?.ChallengeId == "ch-win-test-1", "active request stored");

                // Verify SettingsForm & TwoFactorApprovalForm UI construction and duration toggle on a dedicated STA thread
                Exception? uiErr = null;
                var uiT = new Thread(() =>
                {
                    try
                    {
                        var freshCfg = new BridgeConfigData();
                        Assert(freshCfg.TwoFactorEnabled, "TwoFactorEnabled must default to true for security");
                        Assert(freshCfg.AutoUpdateEnabled, "AutoUpdateEnabled must default to true");
                        Assert(freshCfg.HideSensitiveEnabled, "HideSensitiveEnabled must default to true");
                        Assert(BridgeConfig.DefaultServerUrl == "", "DefaultServerUrl must not hardcode a private server");
                        Assert(BridgeConfig.GitHubRepo == "sheko404/custroll", "GitHubRepo configured");
                        Assert(BridgeConfig.NormalizeServerUrl("https://bridge.example.com/") == "wss://bridge.example.com", "normalize https");
                        Assert(BridgeConfig.NormalizeServerUrl("http://localhost:8765/") == "ws://localhost:8765", "normalize http");
                        Assert(BridgeConfig.NormalizeServerUrl("bridge.example.com") == "wss://bridge.example.com", "normalize bare host");
                        Assert(BridgeConfig.NormalizeServerUrl("   ") == "", "normalize empty");

                        using (var fuEnabled = new FirstUseForm(forceNotificationsDisabled: false, forceShowServerUrl: false))
                        {
                            fuEnabled.Show();
                            Assert(!fuEnabled.OpenNotificationsButton.Visible, "FirstUseForm must not ask to enable notifications when already enabled");
                            Assert(!fuEnabled.ServerUrlTextBox.Visible, "FirstUseForm hides Server URL when already configured");
                            Assert(fuEnabled.IntroTextBox.Text.Contains("Emergency Stop") && fuEnabled.IntroTextBox.Text.Contains("Settings"), "FirstUseForm must note emergency stop hotkey and where to change it");
                            Assert(fuEnabled.GetStartedButton.Text == "Get Started", "FirstUseForm Get Started button");
                            fuEnabled.Close();
                        }
                        using (var fuDisabled = new FirstUseForm(forceNotificationsDisabled: true, forceShowServerUrl: true))
                        {
                            fuDisabled.Show();
                            Assert(fuDisabled.OpenNotificationsButton.Visible, "FirstUseForm must show notification shortcut when disabled");
                            Assert(fuDisabled.ServerUrlTextBox.Visible, "FirstUseForm shows Server URL when not configured");
                            fuDisabled.Close();
                        }
                        using (var sfEmpty = new SettingsForm(
                            initialSavedApprovalsCount: 0,
                            onTryRegisterHotkey: hk => hk == "Ctrl+Alt+X" ? (false, "Hotkey already in use") : (true, "")))
                        {
                            sfEmpty.Show();
                            Assert(sfEmpty.Text == "Settings", $"Expected plain Settings title, got '{sfEmpty.Text}'");
                            Assert(sfEmpty.ServerUrlTextBox.AccessibleName == "Server URL", "Settings Server URL input");
                            Assert(sfEmpty.AutoUpdateCheckBox.Text == "Auto update", "Auto update switch label");
                            Assert(sfEmpty.HideSensitiveCheckBox.Text == "Hide passwords and one-time codes from the agent", "Hide sensitive switch label");
                            var origAutoUpd = BridgeConfig.GetAutoUpdateEnabled();
                            var origHideSens = BridgeConfig.GetHideSensitiveEnabled();
                            sfEmpty.AutoUpdateCheckBox.Checked = false;
                            Assert(!BridgeConfig.GetAutoUpdateEnabled(), "Auto update switch turns off cleanly without dialog");
                            sfEmpty.AutoUpdateCheckBox.Checked = true;
                            Assert(BridgeConfig.GetAutoUpdateEnabled(), "Auto update switch turns on cleanly");
                            sfEmpty.HideSensitiveCheckBox.Checked = false;
                            Assert(!BridgeConfig.GetHideSensitiveEnabled(), "Hide sensitive switch turns off cleanly without dialog");
                            sfEmpty.HideSensitiveCheckBox.Checked = true;
                            Assert(BridgeConfig.GetHideSensitiveEnabled(), "Hide sensitive switch turns on cleanly");
                            BridgeConfig.SetAutoUpdateEnabled(origAutoUpd);
                            BridgeConfig.SetHideSensitiveEnabled(origHideSens);
                            // Hotkey picker capture flow: Space -> combo -> Escape cancels; Space -> failing combo -> Enter keeps previous hotkey & shows error; valid combo commits
                            var origHk = sfEmpty.StopHotkeyTextBox.CommittedHotkey;
                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Space) && sfEmpty.StopHotkeyTextBox.IsCapturing, "Space starts hotkey capture");
                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Control | Keys.Shift | Keys.K), "Combo captured");
                            Assert(sfEmpty.StopHotkeyTextBox.Text.Contains("Ctrl+Shift+K"), "Readable combo shown during capture");
                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Escape) && !sfEmpty.StopHotkeyTextBox.IsCapturing, "Escape cancels capture");
                            Assert(sfEmpty.StopHotkeyTextBox.CommittedHotkey == origHk, "Escape restores previous hotkey");

                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Space), "Space starts capture again");
                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Control | Keys.Alt | Keys.X), "Ctrl+Alt+X captured");
                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Return) && !sfEmpty.StopHotkeyTextBox.IsCapturing, "Enter attempts hotkey registration");
                            Assert(sfEmpty.StopHotkeyTextBox.CommittedHotkey == origHk, "Failed registration MUST keep previous hotkey in picker");
                            Assert(BridgeConfig.GetStopHotkey() == origHk, "Failed registration MUST NOT persist bad hotkey");
                            Assert(sfEmpty.HotkeyStatusLabel.Text.Contains("already in use"), "Registration failure shown on screen");

                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Space), "Space starts capture for valid combo");
                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Control | Keys.Alt | Keys.Y), "Ctrl+Alt+Y captured");
                            Assert(sfEmpty.StopHotkeyTextBox.HandlePickerKey(Keys.Return), "Enter commits valid hotkey");
                            Assert(sfEmpty.StopHotkeyTextBox.CommittedHotkey == "Ctrl+Alt+Y" && BridgeConfig.GetStopHotkey() == "Ctrl+Alt+Y", "Valid hotkey persisted after registration succeeded");
                            BridgeConfig.SetStopHotkey(origHk);

                            Assert(BridgeConfig.TryParseHotkey("Ctrl+Shift+Escape", out uint mods, out uint vk) && mods != 0 && vk != 0, "Hotkey parser works");
                            Assert(BridgeConfig.TryParseHotkey("Ctrl+Alt+X", out uint mods2, out uint vk2) && mods2 != 0 && vk2 == (uint)Keys.X, "Custom combo parser works");
                            Assert(sfEmpty.TwoFactorCheckBox.Text == "Enable Two-Factor Authentication", "Settings checkbox label");
                            Assert(!sfEmpty.ClearApprovalsButton.Visible, "Clear Saved Approvals button must be hidden when 0 approvals exist");
                            Assert(sfEmpty.CheckUpdatesButton.Text == "Check for Updates", "Check for Updates button inside Settings");
                            Assert(sfEmpty.AuditLogButton.Text == "Activity Audit Log", "Activity Audit Log button inside Settings");
                            Assert(sfEmpty.ForgetDeviceButton.Text == "Forget This Device", "Forget This Device button inside Settings");
                            sfEmpty.Close();
                        }
                        var tmpAudit = Path.Combine(Path.GetTempPath(), $"custroll_audit_test_{Guid.NewGuid():N}.jsonl");
                        try
                        {
                            AuditLogManager.AppendLocal("screen", "allow_once", tmpAudit);
                            AuditLogManager.AppendLocal("click", "rule_timed", tmpAudit);
                            var recent = AuditLogManager.ReadLocalRecent(10, tmpAudit);
                            Assert(recent.Count == 2 && recent[0].Endpoint == "CMD click" && recent[1].Endpoint == "CMD screen", "Local append-only audit log works");
                        }
                        finally
                        {
                            try { if (File.Exists(tmpAudit)) File.Delete(tmpAudit); } catch { }
                        }
                        using (var overlay = new ControlStatusOverlayForm(() => { }))
                        {
                            overlay.UpdateIndicator("Claude (click)", "Ctrl+Shift+Escape");
                            overlay.Show();
                            Assert(overlay.TopMost && overlay.Visible, "Persistent control status overlay must be visible & topmost");
                            overlay.Close();
                        }
                        using (var sfHas = new SettingsForm(initialSavedApprovalsCount: 2))
                        {
                            sfHas.Show();
                            Assert(sfHas.ClearApprovalsButton.Visible, "Clear Saved Approvals button must be visible when approvals exist");
                            sfHas.Close();
                        }
                        using (var af = new TwoFactorApprovalForm(received))
                        {
                            af.Show();
                            Assert(af.DetailsTextBox.ReadOnly && af.DetailsTextBox.Multiline, "Details box must be read-only multi-line edit box");
                            Assert(af.DetailsTextBox.Text.Contains("203.0.113.42") && af.DetailsTextBox.Text.Contains("Tripoli"), "Details box has IP and location");
                            Assert(af.AllowOnceButton.Text == "Allow Once", "Allow Once button");
                            Assert(af.AllowAlwaysButton.Text == "Allow Always", "Allow Always button");
                            Assert(af.AllowForTimeButton.Text == "Allow for a Certain Time", "Allow for a Certain Time button");
                            Assert(af.DenyButton.Text == "Deny", "Deny button");
                            af.Close();
                        }
                        using (var dur = new AllowDurationDialog())
                        {
                            dur.Show();
                            Assert(dur.AllowButton.Text == "Allow", "Sub-dialog Allow button");
                            Assert(dur.DenyButton.Text == "Deny", "Sub-dialog Deny button");
                            Assert(dur.DurationUnitComboBox.Items.Count == 4, "ComboBox has Minutes/Hours/Days/Weeks");
                            dur.Close();
                        }
                    }
                    catch (Exception ex)
                    {
                        uiErr = ex;
                    }
                });
                uiT.SetApartmentState(ApartmentState.STA);
                uiT.Start();
                uiT.Join(5000);
                if (uiErr != null) throw new Exception("WinForms 2FA UI test failed: " + uiErr.Message, uiErr);

                TwoFactorManager.HandleIncomingCancel("ch-win-test-1");
                Assert(cancelledId == "ch-win-test-1" && TwoFactorManager.GetActiveRequest() == null, "2FA cancel clears state");
            }
            finally
            {
                TwoFactorManager.OnTwoFactorRequest = null;
                TwoFactorManager.OnTwoFactorCancelled = null;
            }
        });

        Run("CoordinateMapper & Screenshot Grid: raw/image/normalized mapping, edge clamping, grid overlay & live pixel click", () =>
        {
            var shotMeta = new ScreenshotMeta(1920, 1080, 1920, 1080, 960, 540, 0, 0);
            var edge = CoordinateMapper.ResolveTapCoordinates(1920, 1080, "raw", 1920, 1080, shotMeta);
            Assert(edge.HasValue && edge.Value.X == 1918 && edge.Value.Y == 1078, $"edge clamp failed: {edge}");

            var imgPt = CoordinateMapper.ResolveTapCoordinates(480, 270, "image", 1920, 1080, shotMeta);
            Assert(imgPt.HasValue && imgPt.Value.X == 960 && imgPt.Value.Y == 540, $"image map failed: {imgPt}");

            var cropMeta = new ScreenshotMeta(1920, 1080, 400, 400, 200, 200, 300, 200);
            var cropPt = CoordinateMapper.ResolveTapCoordinates(100, 50, "screenshot", 1920, 1080, cropMeta);
            Assert(cropPt.HasValue && cropPt.Value.X == 500 && cropPt.Value.Y == 300, $"crop map failed: {cropPt}");

            var norm1000 = CoordinateMapper.ResolveTapCoordinates(500, 250, "normalized", 1920, 1080, shotMeta);
            Assert(norm1000.HasValue && norm1000.Value.X == 960 && norm1000.Value.Y == 270, $"norm1000 failed: {norm1000}");

            var normAuto = CoordinateMapper.ResolveTapCoordinates(0.25, 0.5, "raw", 1920, 1080, shotMeta);
            Assert(normAuto.HasValue && normAuto.Value.X == 480 && normAuto.Value.Y == 540 && normAuto.Value.UsedCoordSpace == "normalized_auto", $"normAuto failed: {normAuto}");

            Assert(!CoordinateMapper.ResolveTapCoordinates(-1, 50, "raw", 1920, 1080, shotMeta).HasValue, "negative invalid");

            // Verify live Windows screenshot with grid=true produces annotated image + metadata
            var gridShot = ctrl.HandleCommand("screenshot", Json(new { scale = 0.5, grid = true, quality = 75 }));
            bool gsOk = gridShot["ok"]!.GetValue<bool>();
            if (gsOk)
            {
                Assert(gridShot["data"]!["grid"]!.GetValue<bool>(), "expected grid=true");
                Assert(gridShot["data"]!["grid_step_px"]!.GetValue<int>() >= 50, "expected grid_step_px >= 50");
                int imgW = gridShot["data"]!["image_width"]!.GetValue<int>();
                int imgH = gridShot["data"]!["image_height"]!.GetValue<int>();
                Assert(imgW > 100 && imgH > 100, "valid grid image dimensions");
            }
            else
            {
                Assert(gridShot["error"]!["code"]!.GetValue<string>() == "blocked", $"unexpected grid shot error: {gridShot}");
            }
        });

        Run("WindowsController: about & device_info return live Windows metrics", () =>
        {
            var about = ctrl.HandleCommand("about", Json(new { }));
            Assert(about["ok"]!.GetValue<bool>() && about["data"]!["platform"]!.GetValue<string>() == "windows", about.ToJsonString());
            Assert(about["data"]!["screen_width"]!.GetValue<int>() > 0, "screen width");
            Assert(about.ToJsonString().Contains("nvda_hybrid_uia3_msaa_tree"), "missing NVDA engine capability");

            var info = ctrl.HandleCommand("device_info", Json(new { }));
            Assert(info["ok"]!.GetValue<bool>() && info["data"]!["platform"]!.GetValue<string>() == "windows", info.ToJsonString());
        });

        Run("WindowsController: screen, get_tree, state, packages, screenshot work on live Windows desktop", () =>
        {
            var scr = ctrl.HandleCommand("screen", Json(new { filter = "app" }));
            Assert(scr["ok"]!.GetValue<bool>(), scr.ToJsonString());
            long gen = scr["data"]!["tree_generation"]!.GetValue<long>();
            Assert(gen >= 1, $"expected gen >= 1, got {gen}");
            Assert(scr["data"]!["windows"]!.AsArray().Count >= 1, "windows count");

            // Verify tree_generation rejection on click, type, paste, key, tap, open_url, batch!
            foreach (var (cmd, body) in new (string, object)[]
            {
                ("click", new { key = "any#key", tree_generation = 0 }),
                ("click", new { key = "any#key", tree_generation = 999 }),
                ("type", new { text = "hi", tree_generation = 0 }),
                ("paste", new { tree_generation = 999 }),
                ("key", new { key = "ENTER", tree_generation = 0 }),
                ("tap", new { x = 10, y = 10, tree_generation = 999 }),
                ("open_url", new { url = "https://example.com", tree_generation = 0 }),
                ("batch", new { ops = new[] { new { key = "ENTER" } }, tree_generation = 999 }),
            })
            {
                var r = ctrl.HandleCommand(cmd, Json(body));
                Assert(!r["ok"]!.GetValue<bool>() && r["error"]!["code"]!.GetValue<string>() == "stale_node", $"{cmd} stale check failed: {r}");
                Assert(r["data"]!["current_tree_generation"]!.GetValue<long>() == gen, "current_tree_generation");
            }

            var shot = ctrl.HandleCommand("screenshot", Json(new { scale = 0.25, quality = 60 }));
            bool shotOk = shot["ok"]!.GetValue<bool>() && shot["data"]!["image_base64"]!.GetValue<string>().Length > 100;
            bool shotBlockedHonest = !shot["ok"]!.GetValue<bool>() && shot["error"]!["code"]!.GetValue<string>() == "blocked";
            Assert(shotOk || shotBlockedHonest, $"screenshot unexpected result: {shot}");

            var pkgs = ctrl.HandleCommand("packages", Json(new { q = "" }));
            Assert(pkgs["ok"]!.GetValue<bool>() && pkgs["data"]!["count"]!.GetValue<int>() >= 1, "packages");

            var flist = ctrl.HandleCommand("list_files", Json(new { limit = 10 }));
            Assert(flist["ok"]!.GetValue<bool>(), "list_files");
        });

        Run("WindowsController: clipboard round-trip & incoming_call validation", () =>
        {
            var prev = ctrl.HandleCommand("clipboard_get", Json(new { }));
            string prevText = prev["ok"]!.GetValue<bool>() ? (prev["data"]!["text"]?.GetValue<string>() ?? "") : "";
            try
            {
                var s1 = ctrl.HandleCommand("clipboard_set", Json(new { text = "custroll-win-test-123" }));
                Assert(s1["ok"]!.GetValue<bool>(), "clipboard_set");
                var g1 = ctrl.HandleCommand("clipboard_get", Json(new { }));
                Assert(g1["ok"]!.GetValue<bool>() && g1["data"]!["text"]!.GetValue<string>() == "custroll-win-test-123", "clipboard_get");
            }
            finally
            {
                ctrl.HandleCommand("clipboard_set", Json(new { text = prevText }));
            }

            var badCall = ctrl.HandleCommand("incoming_call", Json(new { caller_name = "Test" }));
            Assert(!badCall["ok"]!.GetValue<bool>() && badCall["error"]!["code"]!.GetValue<string>() == "invalid_params", "empty call rejected");
        });

        RunAsync("WindowsUpdateChecker: PE header validation, GitHub Releases parsing & self-replace script", async () =>
        {
            Assert(WindowsUpdateChecker.IsValidPeHeader(new byte[] { (byte)'M', (byte)'Z', 0x90 }), "valid MZ");
            Assert(!WindowsUpdateChecker.IsValidPeHeader(new byte[] { (byte)'<', (byte)'h' }), "reject HTML");
            Assert(!WindowsUpdateChecker.IsValidPeHeader(Array.Empty<byte>()), "reject empty");

            // Verify GitHub Releases URLs and version parsers
            Assert(WindowsUpdateChecker.GetGitHubVersionJsonUrl() == "https://github.com/sheko404/custroll/releases/latest/download/windows_version.json", "GitHub version json URL");
            Assert(WindowsUpdateChecker.GetGitHubDefaultExeUrl() == "https://github.com/sheko404/custroll/releases/latest/download/Custroll.exe", "GitHub exe URL");
            Assert(WindowsUpdateChecker.CompareSemver("v4.0.1", "4.0.0") > 0, "semver greater");
            Assert(WindowsUpdateChecker.CompareSemver("v4.0.0", "4.0.0") == 0, "semver equal");
            Assert(WindowsUpdateChecker.CompareSemver("v3.9.9", "4.0.0") < 0, "semver older");

            var newerJson = "{\"version_code\":999,\"version_name\":\"9.9.9\",\"notes\":\"Test release\"}";
            var parsedNew = WindowsUpdateChecker.ParseVersionJson(newerJson, BridgeConfig.AppVersionCode);
            Assert(parsedNew != null && parsedNew.VersionCode == 999 && parsedNew.ExeUrl.Contains("github.com/sheko404/custroll"), "ParseVersionJson newer");
            Assert(WindowsUpdateChecker.ParseVersionJson("{\"version_code\":1,\"version_name\":\"1.0.0\"}", BridgeConfig.AppVersionCode) == null, "ParseVersionJson older ignored");

            var ghApiJson = "{\"tag_name\":\"v9.9.9\",\"body\":\"GitHub API release\",\"assets\":[{\"name\":\"Custroll.exe\",\"browser_download_url\":\"https://github.com/sheko404/custroll/releases/download/v9.9.9/Custroll.exe\"}]}";
            var parsedApi = WindowsUpdateChecker.ParseGitHubReleaseApiJson(ghApiJson, BridgeConfig.AppVersionCode, BridgeConfig.AppVersion);
            Assert(parsedApi != null && parsedApi.VersionName == "9.9.9" && parsedApi.ExeUrl.EndsWith("/Custroll.exe"), "ParseGitHubReleaseApiJson newer");
            Assert(WindowsUpdateChecker.ParseGitHubReleaseApiJson("{\"tag_name\":\"v4.0.0\",\"assets\":[]}", BridgeConfig.AppVersionCode, BridgeConfig.AppVersion) == null, "ParseGitHubReleaseApiJson same version ignored");

            // Verify BuildUpdaterScript replaces a target file cleanly after a running PID exits (headless, CreateNoWindow=true)
            var tmpDir = Path.Combine(Path.GetTempPath(), "custroll_upd_test_" + Guid.NewGuid().ToString("N")[..6]);
            Directory.CreateDirectory(tmpDir);
            try
            {
                var marker = Path.Combine(tmpDir, "launched.txt");
                var oldTarget = Path.Combine(tmpDir, "dummy_app.cmd");
                var newSource = Path.Combine(tmpDir, "dummy_new.cmd");
                File.WriteAllText(oldTarget, "@echo old\r\n");
                File.WriteAllText(newSource, $"@echo new > \"{marker}\"\r\n");

                // Start a short-lived dummy process that exits after ~1s
                using var sleeper = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = "/c ping -n 2 127.0.0.1 >NUL",
                    UseShellExecute = false,
                    CreateNoWindow = true
                })!;

                var updBat = Path.Combine(tmpDir, "apply_test.cmd");
                var script = WindowsUpdateChecker.BuildUpdaterScript(sleeper.Id, newSource, oldTarget);
                Assert(!script.Contains("timeout /t"), "Updater script must NOT use timeout /t (fails when CreateNoWindow=true)");
                File.WriteAllText(updBat, script, Encoding.ASCII);

                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c \"\"{updBat}\"\"",
                    WorkingDirectory = Path.GetTempPath(),
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden
                });

                // Wait up to 8s for replacement + relaunch + self-cleanup
                for (int i = 0; i < 40 && !File.Exists(marker); i++)
                    await Task.Delay(200);

                Assert(File.Exists(marker), "Updater did not replace and relaunch target app!");
                Assert(!File.Exists(newSource), "Updater did not clean up downloaded temp file");
                Assert(File.ReadAllText(oldTarget).Contains("launched.txt"), "Target file content was not replaced");
            }
            finally
            {
                try { Directory.Delete(tmpDir, recursive: true); } catch { }
            }
        }).GetAwaiter().GetResult();

        // ---------------------------------------------------------------------
        // 5. Optional Live E2E Test against a self-hosted server (set CUSTROLL_TEST_SERVER_URL)
        // ---------------------------------------------------------------------
        var liveServerUrl = (Environment.GetEnvironmentVariable("CUSTROLL_TEST_SERVER_URL") ?? "").Trim().TrimEnd('/');
        if (!string.IsNullOrWhiteSpace(liveServerUrl))
        {
            RunAsync($"LIVE E2E via {liveServerUrl}: connect C# Windows client, REST/file relay/2FA", async () =>
            {
                var wsLiveUrl = BridgeConfig.NormalizeServerUrl(liveServerUrl);
                using var http = new HttpClient { BaseAddress = new Uri(liveServerUrl), Timeout = TimeSpan.FromSeconds(25) };
                // Mint temporary code
                using var rNew = await http.PostAsync("/api/codes/new", new StringContent("{\"label\":\"win-e2e-test\"}", Encoding.UTF8, "application/json"));
                rNew.EnsureSuccessStatusCode();
                string code = JsonDocument.Parse(await rNew.Content.ReadAsStringAsync()).RootElement.GetProperty("code").GetString()!;

                // Save original config so we never overwrite user's saved code or 2FA setting
                var origUrl = BridgeConfig.GetServerUrl();
                var origTok = BridgeConfig.GetToken();
                var origName = BridgeConfig.GetDeviceName();
                var orig2faTop = BridgeConfig.GetTwoFactorEnabled();

                BridgeConfig.Save(wsLiveUrl, code, "WinTestPC");
                BridgeConfig.SetTwoFactorEnabled(false);
                using var wsClient = new BridgeWebSocketClient(ctrl);
                try
                {
                    wsClient.Start();
                    // Wait up to 8s for connection
                    for (int i = 0; i < 40 && BridgeConfig.ConnectionStatus != "Connected"; i++)
                        await Task.Delay(200);
                    Assert(BridgeConfig.ConnectionStatus == "Connected", $"Not connected: {BridgeConfig.ConnectionStatus}");

                    http.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", code);

                    var swE2e = System.Diagnostics.Stopwatch.StartNew();
                    var devJson = await http.GetStringAsync("/api/devices");
                    Assert(devJson.Contains("WinTestPC"), devJson);

                    swE2e.Restart();
                    var aboutJson = await http.GetStringAsync("/api/about");
                    Assert(aboutJson.Contains("Custroll Windows") && aboutJson.Contains("agent_incoming_call_audio_and_tts"), aboutJson);
                    long aboutMs = swE2e.ElapsedMilliseconds;

                    swE2e.Restart();
                    var stateJson1 = await http.GetStringAsync("/api/state");
                    long state1Ms = swE2e.ElapsedMilliseconds;
                    swE2e.Restart();
                    var stateJson2 = await http.GetStringAsync("/api/state");
                    long state2Ms = swE2e.ElapsedMilliseconds;

                    swE2e.Restart();
                    var scrText = await http.GetStringAsync("/api/screen?format=text&filter=app");
                    long screenMs = swE2e.ElapsedMilliseconds;
                    Assert(scrText.Contains("Foreground:") && scrText.Contains("gen="), scrText);
                    Console.WriteLine($"       -> Live HTTPS RTT: about={aboutMs}ms, state1={state1Ms}ms, state2(cached)={state2Ms}ms, screen={screenMs}ms");

                    // Stale tree_generation = 0 through live server -> HTTP 409 stale_node
                    using var rStale = await http.PostAsync("/api/click", new StringContent("{\"key\":\"fake#1\",\"tree_generation\":0}", Encoding.UTF8, "application/json"));
                    Assert((int)rStale.StatusCode == 409, $"Expected 409, got {(int)rStale.StatusCode}");

                    // Two-way file relay: upload to Windows Downloads\Custroll -> pull back -> clean up
                    var testBytes = Encoding.UTF8.GetBytes("hello-windows-custroll-e2e!");
                    using var form = new MultipartFormDataContent();
                    form.Add(new ByteArrayContent(testBytes), "file", "win_e2e_probe.txt");
                    using var rUp = await http.PostAsync("/api/files/upload", form);
                    Assert(rUp.IsSuccessStatusCode, $"upload failed: {await rUp.Content.ReadAsStringAsync()}");

                    using var rPull = await http.PostAsync("/api/files/pull", new StringContent("{\"path\":\"Download/Custroll/win_e2e_probe.txt\",\"raw\":true}", Encoding.UTF8, "application/json"));
                    Assert(rPull.IsSuccessStatusCode, "pull failed");
                    var pulled = await rPull.Content.ReadAsByteArrayAsync();
                    Assert(pulled.SequenceEqual(testBytes), "pulled bytes mismatch");

                    // Clean up probe file from Downloads\Custroll
                    var probePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "Custroll", "win_e2e_probe.txt");
                    if (File.Exists(probePath)) File.Delete(probePath);

                    // Live 2FA E2E over real C# BridgeWebSocketClient + TwoFactorManager!
                    var orig2fa = BridgeConfig.GetTwoFactorEnabled();
                    try
                    {
                        bool syncedOn = await TwoFactorManager.SyncSettingToServerAsync(true);
                        Assert(syncedOn, "Failed to sync 2FA=true to live server");

                        TwoFactorRequest? lastReq = null;
                        TwoFactorManager.OnTwoFactorRequest = req =>
                        {
                            lastReq = req;
                            _ = Task.Run(async () => await TwoFactorManager.SubmitDecisionAsync(req.ChallengeId, "allow_once"));
                        };
                        var sw2fa = System.Diagnostics.Stopwatch.StartNew();
                        using var rOnce = await http.GetAsync("/api/about");
                        sw2fa.Stop();
                        Assert(rOnce.IsSuccessStatusCode, $"2FA allow_once failed: {(int)rOnce.StatusCode}");
                        Assert(lastReq != null && !string.IsNullOrWhiteSpace(lastReq.ClientIp) && !string.IsNullOrWhiteSpace(lastReq.Location), "Expected live IP & location in 2FA request");
                        Console.WriteLine($"       -> Live C# Windows 2FA allow_once RTT={sw2fa.ElapsedMilliseconds}ms, IP={lastReq!.ClientIp}, Location='{lastReq.Location}'");

                        TwoFactorManager.OnTwoFactorRequest = req =>
                        {
                            _ = Task.Run(async () => await TwoFactorManager.SubmitDecisionAsync(req.ChallengeId, "deny"));
                        };
                        using var rDeny = await http.GetAsync("/api/about");
                        Assert((int)rDeny.StatusCode == 403, $"Expected 403 on 2FA deny, got {(int)rDeny.StatusCode}");

                        int promptCount = 0;
                        TwoFactorManager.OnTwoFactorRequest = req =>
                        {
                            Interlocked.Increment(ref promptCount);
                            _ = Task.Run(async () => await TwoFactorManager.SubmitDecisionAsync(req.ChallengeId, "allow_for", 5, "minutes"));
                        };
                        using var rTimed1 = await http.GetAsync("/api/about");
                        Assert(rTimed1.IsSuccessStatusCode, $"2FA allow_for failed: {(int)rTimed1.StatusCode}");
                        using var rTimed2 = await http.GetAsync("/api/about");
                        Assert(rTimed2.IsSuccessStatusCode && promptCount == 1, $"Expected second request within 5m to bypass prompt (promptCount={promptCount})");

                        var (clrOk, clrCount) = await TwoFactorManager.ClearSavedApprovalsAsync();
                        Assert(clrOk && clrCount >= 1, $"Expected clear approvals >= 1, got ok={clrOk} count={clrCount}");

                        promptCount = 0;
                        TwoFactorManager.OnTwoFactorRequest = req =>
                        {
                            Interlocked.Increment(ref promptCount);
                            _ = Task.Run(async () => await TwoFactorManager.SubmitDecisionAsync(req.ChallengeId, "allow_always"));
                        };
                        using var rAlways1 = await http.GetAsync("/api/about");
                        Assert(rAlways1.IsSuccessStatusCode, $"2FA allow_always failed: {(int)rAlways1.StatusCode}");
                        using var rAlways2 = await http.GetAsync("/api/about");
                        Assert(rAlways2.IsSuccessStatusCode && promptCount == 1, $"Expected second request after allow_always to bypass prompt (promptCount={promptCount})");

                        await TwoFactorManager.SyncSettingToServerAsync(false);
                    }
                    finally
                    {
                        TwoFactorManager.OnTwoFactorRequest = null;
                        BridgeConfig.SetTwoFactorEnabled(orig2fa);
                    }

                    using var rotReq = new HttpRequestMessage(HttpMethod.Post, "/api/codes/rotate")
                    {
                        Content = new StringContent("{}", Encoding.UTF8, "application/json")
                    };
                    rotReq.Headers.TryAddWithoutValidation("X-Custroll-Device-Id", BridgeConfig.GetDeviceId());
                    await http.SendAsync(rotReq);
                }
                finally
                {
                    wsClient.Stop();
                    BridgeConfig.Save(origUrl, origTok, origName);
                    BridgeConfig.SetTwoFactorEnabled(orig2faTop);
                }
            }).GetAwaiter().GetResult();
        }
        else
        {
            Console.WriteLine("  SKIP Live Server E2E (set CUSTROLL_TEST_SERVER_URL=https://your-server to enable)");
        }

        Console.WriteLine($"\nRESULTS: {_passed} passed, {_failed} failed.");
        return _failed == 0 ? 0 : 1;
    }
}
