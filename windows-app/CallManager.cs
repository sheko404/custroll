using System.IO;
using System.Media;
using System.Windows.Media;

namespace Custroll.Windows;

/// <summary>
/// Manages incoming agent calls on Windows:
/// - Plays looping system ringtone (Ring01.wav or synthesized classic phone ring WAV)
/// - Shows topmost IncomingCallForm with Answer / Decline / Replay / Hang Up
/// - On Answer: plays downloaded MP3/WAV/M4A/WMA via WPF MediaPlayer OR speaks via Windows SAPI TTS
/// </summary>
public static class CallManager
{
    private static readonly object SyncLock = new();
    private static readonly List<Action<CallSession?>> Listeners = new();

    private static CallSession? _activeSession;
    private static ManualResetEventSlim? _activeWait;
    private static SoundPlayer? _ringPlayer;
    private static CancellationTokenSource? _ringTimeoutCts;
    private static CancellationTokenSource? _playbackCts;
    private static System.Windows.Threading.Dispatcher? _mediaDispatcher;
    private static MediaPlayer? _audioPlayer;
    private static dynamic? _sapiVoice;
    private static IncomingCallForm? _callForm;

    public static Control? UiInvoker { get; set; }
    public static Action<string, string>? OnIncomingCallAlert { get; set; }

    public static void AddListener(Action<CallSession?> l)
    {
        lock (SyncLock) Listeners.Add(l);
    }

    public static void RemoveListener(Action<CallSession?> l)
    {
        lock (SyncLock) Listeners.Remove(l);
    }

    public static CallSession? GetActiveSession()
    {
        lock (SyncLock) return _activeSession;
    }

    private static void NotifyListeners()
    {
        CallSession? s;
        Action<CallSession?>[] snap;
        lock (SyncLock)
        {
            s = _activeSession;
            snap = Listeners.ToArray();
        }
        void invokeAll()
        {
            foreach (var l in snap)
            {
                try { l(s); } catch { }
            }
        }
        if (UiInvoker != null && UiInvoker.IsHandleCreated)
            UiInvoker.BeginInvoke(invokeAll);
        else
            invokeAll();
    }

    public static (CallSession? Session, ManualResetEventSlim? DoneSignal) StartIncomingCall(CallSpec spec)
    {
        CallSession session;
        ManualResetEventSlim signal;
        lock (SyncLock)
        {
            if (_activeSession != null && !_activeSession.IsTerminal())
                return (null, null);

            session = new CallSession(spec);
            signal = new ManualResetEventSlim(false);
            _activeSession = session;
            _activeWait = signal;
            _ringTimeoutCts?.Cancel();
            _ringTimeoutCts = new CancellationTokenSource();
        }

        NativeWin32.WakeDisplay();
        StartRinging();
        ShowIncomingCallWindow();
        try { OnIncomingCallAlert?.Invoke(spec.CallerName, spec.Message); } catch { }
        NotifyListeners();

        var cts = _ringTimeoutCts;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay((int)Math.Clamp(spec.RingTimeoutMs, 5000, 120_000), cts!.Token);
                if (session.MarkMissed())
                {
                    BridgeConfig.Log($"Agent call missed: {spec.CallerName}");
                    CleanupMedia(spec.AudioPath);
                    NotifyListeners();
                    signal.Set();
                }
            }
            catch (TaskCanceledException) { }
        });

        return (session, signal);
    }

    public static bool AnswerCall(string? callId = null)
    {
        CallSession? session;
        lock (SyncLock)
        {
            session = _activeSession;
            if (session == null) return false;
            if (!string.IsNullOrEmpty(callId) && session.Spec.CallId != callId) return false;
            if (!session.Answer()) return false;
            _ringTimeoutCts?.Cancel();
        }

        StopRinging();
        StopWindowFlash();
        BridgeConfig.Log($"Agent call answered: {session.Spec.CallerName}");
        NotifyListeners();
        PlayCallContent(session);
        return true;
    }

    public static void ReplayCurrentAudio()
    {
        CallSession? session;
        lock (SyncLock) session = _activeSession;
        if (session == null || session.IsTerminal()) return;
        StopPlayback();
        PlayCallContent(session);
    }

    public static bool DeclineCall(string? callId = null)
    {
        CallSession? session;
        ManualResetEventSlim? signal;
        lock (SyncLock)
        {
            session = _activeSession;
            signal = _activeWait;
            if (session == null) return false;
            if (!string.IsNullOrEmpty(callId) && session.Spec.CallId != callId) return false;
            if (!session.Decline()) return false;
            _ringTimeoutCts?.Cancel();
        }
        CleanupMedia(session.Spec.AudioPath);
        BridgeConfig.Log($"Agent call declined: {session.Spec.CallerName}");
        NotifyListeners();
        signal?.Set();
        return true;
    }

    public static bool HangUpCall(string? callId = null)
    {
        CallSession? session;
        ManualResetEventSlim? signal;
        lock (SyncLock)
        {
            session = _activeSession;
            signal = _activeWait;
            if (session == null) return false;
            if (!string.IsNullOrEmpty(callId) && session.Spec.CallId != callId) return false;
            if (!session.HangUp()) return false;
            _ringTimeoutCts?.Cancel();
        }
        CleanupMedia(session.Spec.AudioPath);
        BridgeConfig.Log($"Agent call ended by user: {session.Spec.CallerName}");
        NotifyListeners();
        signal?.Set();
        return true;
    }

    public static bool CancelCall(string? callId = null)
    {
        CallSession? session;
        ManualResetEventSlim? signal;
        lock (SyncLock)
        {
            session = _activeSession;
            signal = _activeWait;
            if (session == null) return false;
            if (!string.IsNullOrEmpty(callId) && session.Spec.CallId != callId) return false;
            if (!session.Cancel()) return false;
            _ringTimeoutCts?.Cancel();
        }
        CleanupMedia(session.Spec.AudioPath);
        BridgeConfig.Log($"Agent call cancelled: {session.Spec.CallerName}");
        NotifyListeners();
        signal?.Set();
        return true;
    }

    private static void PlayCallContent(CallSession session)
    {
        session.StartPlaying();
        NotifyListeners();
        var cts = new CancellationTokenSource();
        lock (SyncLock)
        {
            _playbackCts?.Cancel();
            _playbackCts = cts;
        }

        if (!string.IsNullOrEmpty(session.Spec.AudioPath) && File.Exists(session.Spec.AudioPath))
        {
            PlayAudioFileAsync(session, session.Spec.AudioPath, cts.Token);
            return;
        }

        if (!string.IsNullOrEmpty(session.Spec.Message))
        {
            SpeakMessageAsync(session, cts.Token);
            return;
        }

        FinishPlayback(session);
    }

    private static void PlayAudioFileAsync(CallSession session, string path, CancellationToken ct)
    {
        var t = new Thread(() =>
        {
            try
            {
                var disp = System.Windows.Threading.Dispatcher.CurrentDispatcher;
                _mediaDispatcher = disp;
                var mp = new MediaPlayer();
                _audioPlayer = mp;

                mp.MediaEnded += (_, _) =>
                {
                    mp.Close();
                    disp.BeginInvokeShutdown(System.Windows.Threading.DispatcherPriority.Background);
                    if (!ct.IsCancellationRequested)
                        FinishPlayback(session);
                };
                mp.MediaFailed += (_, e) =>
                {
                    mp.Close();
                    disp.BeginInvokeShutdown(System.Windows.Threading.DispatcherPriority.Background);
                    if (!ct.IsCancellationRequested)
                    {
                        if (!string.IsNullOrEmpty(session.Spec.Message))
                            SpeakMessageAsync(session, ct);
                        else
                        {
                            session.Fail($"Audio playback failed: {e.ErrorException?.Message}");
                            CleanupMedia(session.Spec.AudioPath);
                            NotifyListeners();
                            _activeWait?.Set();
                        }
                    }
                };

                mp.Open(new Uri(path));
                mp.Volume = 1.0;
                mp.Play();
                System.Windows.Threading.Dispatcher.Run();
            }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested)
                {
                    if (!string.IsNullOrEmpty(session.Spec.Message))
                        SpeakMessageAsync(session, ct);
                    else
                    {
                        session.Fail($"Audio player error: {ex.Message}");
                        CleanupMedia(session.Spec.AudioPath);
                        NotifyListeners();
                        _activeWait?.Set();
                    }
                }
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = true;
        t.Start();
    }

    private static void SpeakMessageAsync(CallSession session, CancellationToken ct)
    {
        var t = new Thread(() =>
        {
            try
            {
                var sapiType = Type.GetTypeFromProgID("SAPI.SpVoice");
                if (sapiType == null)
                    throw new InvalidOperationException("Windows SAPI TTS is unavailable.");

                dynamic voice = Activator.CreateInstance(sapiType)!;
                _sapiVoice = voice;
                // Map speechRate (0.5..2.0) to SAPI Rate (-6..+6)
                int sapiRate = (int)Math.Round((Math.Clamp(session.Spec.SpeechRate, 0.5f, 2.0f) - 1.0f) * 6.0f);
                voice.Rate = Math.Clamp(sapiRate, -10, 10);
                voice.Volume = 100;

                if (!string.IsNullOrWhiteSpace(session.Spec.Language))
                {
                    try
                    {
                        string lang = session.Spec.Language.Trim().ToLowerInvariant();
                        var voices = voice.GetVoices();
                        for (int i = 0; i < voices.Count; i++)
                        {
                            var v = voices.Item(i);
                            string desc = ((string)v.GetDescription()).ToLowerInvariant();
                            if (desc.Contains(lang) || (lang.StartsWith("ar") && desc.Contains("arab")) || (lang.StartsWith("en") && desc.Contains("english")))
                            {
                                voice.Voice = v;
                                break;
                            }
                        }
                    }
                    catch { }
                }

                // Speak synchronously on this worker thread (flags=0); StopPlayback cancels via Speak("", 2)
                voice.Speak(session.Spec.Message, 0);
                if (!ct.IsCancellationRequested)
                    FinishPlayback(session);
            }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested)
                {
                    session.Fail($"TTS playback failed: {ex.Message}");
                    CleanupMedia(session.Spec.AudioPath);
                    NotifyListeners();
                    _activeWait?.Set();
                }
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = true;
        t.Start();
    }

    private static void FinishPlayback(CallSession session)
    {
        if (!session.Spec.AutoHangUpAfterAudio)
        {
            NotifyListeners();
            return;
        }
        _ = Task.Run(async () =>
        {
            await Task.Delay(1200);
            if (session.CompletePlayback())
            {
                CleanupMedia(session.Spec.AudioPath);
                NotifyListeners();
                _activeWait?.Set();
            }
        });
    }

    private static void StartRinging()
    {
        StopRinging();
        try
        {
            var ringWav = @"C:\Windows\Media\Ring01.wav";
            if (File.Exists(ringWav))
            {
                _ringPlayer = new SoundPlayer(ringWav);
            }
            else
            {
                _ringPlayer = new SoundPlayer(BuildSynthRingWav());
            }
            _ringPlayer.PlayLooping();
        }
        catch { }
    }

    private static MemoryStream BuildSynthRingWav()
    {
        // Classic gentle dual-tone phone ring (440 Hz + 480 Hz, 0.8s on / 1.2s off)
        const int sampleRate = 16000;
        const int totalSamples = sampleRate * 2;
        var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, System.Text.Encoding.ASCII, leaveOpen: true);
        int dataBytes = totalSamples * 2;
        bw.Write("RIFF"u8.ToArray());
        bw.Write(36 + dataBytes);
        bw.Write("WAVEfmt "u8.ToArray());
        bw.Write(16);
        bw.Write((short)1);
        bw.Write((short)1);
        bw.Write(sampleRate);
        bw.Write(sampleRate * 2);
        bw.Write((short)2);
        bw.Write((short)16);
        bw.Write("data"u8.ToArray());
        bw.Write(dataBytes);
        for (int i = 0; i < totalSamples; i++)
        {
            double t = (double)i / sampleRate;
            short sample = 0;
            if (t < 0.8)
            {
                double env = Math.Min(1.0, t * 25.0) * Math.Min(1.0, (0.8 - t) * 25.0);
                double wave = 0.5 * (Math.Sin(2 * Math.PI * 440 * t) + Math.Sin(2 * Math.PI * 480 * t));
                sample = (short)(wave * env * 12000);
            }
            bw.Write(sample);
        }
        ms.Position = 0;
        return ms;
    }

    private static void StopRinging()
    {
        try { _ringPlayer?.Stop(); _ringPlayer?.Dispose(); } catch { }
        _ringPlayer = null;
    }

    private static void StopPlayback()
    {
        try { _playbackCts?.Cancel(); } catch { }
        try
        {
            var disp = _mediaDispatcher;
            var mp = _audioPlayer;
            if (disp != null && !disp.HasShutdownStarted)
            {
                disp.BeginInvoke(() =>
                {
                    try { mp?.Stop(); mp?.Close(); } catch { }
                    disp.BeginInvokeShutdown(System.Windows.Threading.DispatcherPriority.Background);
                });
            }
        }
        catch { }
        _audioPlayer = null;
        _mediaDispatcher = null;
        try
        {
            // SVSFPurgeBeforeSpeak = 2 stops current SAPI utterance immediately
            _sapiVoice?.Speak("", 2);
        }
        catch { }
        _sapiVoice = null;
    }

    private static void CleanupMedia(string audioPath)
    {
        StopRinging();
        StopPlayback();
        StopWindowFlash();
        if (!string.IsNullOrEmpty(audioPath))
        {
            try { if (File.Exists(audioPath)) File.Delete(audioPath); } catch { }
        }
    }

    private static void StopWindowFlash()
    {
        void stop()
        {
            try
            {
                if (_callForm != null && !_callForm.IsDisposed && _callForm.IsHandleCreated)
                    NativeWin32.StopFlashing(_callForm.Handle);
            }
            catch { }
        }
        if (UiInvoker != null && UiInvoker.IsHandleCreated)
            UiInvoker.BeginInvoke(stop);
    }

    public static void FocusIncomingCallWindow()
    {
        ShowIncomingCallWindow();
    }

    private static void ShowIncomingCallWindow()
    {
        void open()
        {
            try
            {
                if (_callForm == null || _callForm.IsDisposed)
                    _callForm = new IncomingCallForm();
                _callForm.RefreshState();
                // Standalone top-level popup (never owned by hidden MainForm) so calls pop up
                // normally like WhatsApp Desktop even when Custroll is running in the background tray.
                _callForm.ShowInTaskbar = true;
                _callForm.TopMost = true;
                if (!_callForm.Visible) _callForm.Show();
                _callForm.WindowState = FormWindowState.Normal;
                NativeWin32.ForceForegroundTopMost(_callForm.Handle);
                _callForm.BringToFront();
                _callForm.Activate();
                NativeWin32.StartFlashing(_callForm.Handle);
            }
            catch { }
        }
        if (UiInvoker != null && UiInvoker.IsHandleCreated)
            UiInvoker.BeginInvoke(open);
    }
}
