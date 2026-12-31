namespace Custroll.Windows;

public enum CallPhase
{
    Ringing,
    Answered,
    Playing,
    Completed,
    Declined,
    Missed,
    HungUp,
    Cancelled,
    Error
}

public sealed record CallSpec(
    string CallId,
    string CallerName,
    string Message,
    string AudioPath = "",
    string Language = "",
    float SpeechRate = 1.0f,
    long RingTimeoutMs = 35_000L,
    bool AutoHangUpAfterAudio = true,
    long StartedAtMs = 0L
)
{
    public long EffectiveStartedAtMs => StartedAtMs > 0L ? StartedAtMs : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    public string PlaybackMode => !string.IsNullOrEmpty(AudioPath) ? "audio" : "tts";
}

public sealed record CallOutcome(
    string CallId,
    string CallerName,
    CallPhase Phase,
    bool Answered,
    string PlaybackMode,
    long RingDurationMs,
    long TotalDurationMs,
    string ErrorMessage = ""
)
{
    public string StatusName => Phase switch
    {
        CallPhase.HungUp => "hung_up",
        _ => Phase.ToString().ToLowerInvariant()
    };
}

public sealed class CallSession
{
    private readonly object _lock = new();
    private CallPhase _phase = CallPhase.Ringing;
    private long _answeredAtMs;
    private long _endedAtMs;
    private string _errorMsg = "";
    private readonly long _startedAtMs;

    public CallSpec Spec { get; }

    public CallSession(CallSpec spec)
    {
        Spec = spec;
        _startedAtMs = spec.EffectiveStartedAtMs;
    }

    public CallPhase CurrentPhase()
    {
        lock (_lock) return _phase;
    }

    public bool IsTerminal()
    {
        lock (_lock)
        {
            return _phase is CallPhase.Completed or CallPhase.Declined or CallPhase.Missed
                or CallPhase.HungUp or CallPhase.Cancelled or CallPhase.Error;
        }
    }

    public bool Answer(long? nowMs = null)
    {
        lock (_lock)
        {
            if (_phase != CallPhase.Ringing) return false;
            _phase = CallPhase.Answered;
            _answeredAtMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return true;
        }
    }

    public bool StartPlaying()
    {
        lock (_lock)
        {
            if (_phase != CallPhase.Answered && _phase != CallPhase.Playing) return false;
            _phase = CallPhase.Playing;
            return true;
        }
    }

    public bool Decline(long? nowMs = null)
    {
        lock (_lock)
        {
            if (_phase != CallPhase.Ringing) return false;
            _phase = CallPhase.Declined;
            _endedAtMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return true;
        }
    }

    public bool MarkMissed(long? nowMs = null)
    {
        lock (_lock)
        {
            if (_phase != CallPhase.Ringing) return false;
            _phase = CallPhase.Missed;
            _endedAtMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return true;
        }
    }

    public bool HangUp(long? nowMs = null)
    {
        lock (_lock)
        {
            if (IsTerminal()) return false;
            _phase = _phase == CallPhase.Ringing ? CallPhase.Declined : CallPhase.HungUp;
            _endedAtMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return true;
        }
    }

    public bool CompletePlayback(long? nowMs = null)
    {
        lock (_lock)
        {
            if (_phase != CallPhase.Answered && _phase != CallPhase.Playing) return false;
            _phase = CallPhase.Completed;
            _endedAtMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return true;
        }
    }

    public bool Cancel(long? nowMs = null)
    {
        lock (_lock)
        {
            if (IsTerminal()) return false;
            _phase = CallPhase.Cancelled;
            _endedAtMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return true;
        }
    }

    public bool Fail(string msg, long? nowMs = null)
    {
        lock (_lock)
        {
            if (IsTerminal()) return false;
            _phase = CallPhase.Error;
            _errorMsg = msg;
            _endedAtMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            return true;
        }
    }

    public CallOutcome SnapshotOutcome(long? nowMs = null)
    {
        lock (_lock)
        {
            var end = _endedAtMs > 0L ? _endedAtMs : (nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            var answered = _answeredAtMs > 0L;
            var ringDur = Math.Max(0L, answered ? (_answeredAtMs - _startedAtMs) : (end - _startedAtMs));
            var totalDur = Math.Max(0L, end - _startedAtMs);
            return new CallOutcome(
                CallId: Spec.CallId,
                CallerName: Spec.CallerName,
                Phase: _phase,
                Answered: answered,
                PlaybackMode: Spec.PlaybackMode,
                RingDurationMs: ringDur,
                TotalDurationMs: totalDur,
                ErrorMessage: _errorMsg
            );
        }
    }
}

public static class CallValidator
{
    public static string? Validate(string message, string audioUrl)
    {
        if (string.IsNullOrWhiteSpace(message) && string.IsNullOrWhiteSpace(audioUrl))
            return "Provide either 'message' (spoken via TTS) or audio ('audio_base64', 'audio_url', or file upload).";
        return null;
    }
}
