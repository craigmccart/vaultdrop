// Modal dialogs would deadlock an automated run: MessageBox blocks the
// dispatcher, and the password prompt is a ShowDialog. These watchers answer
// them the way a person would, and record what was said so tests can assert on it.
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using VaultDrop.Windows;

namespace VaultDrop.UiTests;

/// <summary>Answers Win32 message boxes raised by this process.</summary>
public sealed class MessageBoxWatcher : IDisposable
{
    private const int WM_GETTEXT = 0x000D;
    private const int WM_COMMAND = 0x0111;
    private const int IDOK = 1, IDYES = 6, IDNO = 7;

    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc cb, IntPtr p);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr h, StringBuilder s, int max);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string? cls, string? title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, StringBuilder l);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
    private delegate bool EnumProc(IntPtr h, IntPtr p);

    private readonly DispatcherTimer _timer;
    private readonly uint _pid = (uint)Environment.ProcessId;

    /// <summary>Text of every dialog answered, in order.</summary>
    public List<string> Seen { get; } = new();

    /// <summary>Which button to press next. Yes by default; set per test.</summary>
    public bool AnswerYes { get; set; } = true;

    public MessageBoxWatcher()
    {
        _timer = new DispatcherTimer(DispatcherPriority.Send) { Interval = TimeSpan.FromMilliseconds(120) };
        _timer.Tick += (_, _) => Sweep();
        _timer.Start();
    }

    private void Sweep()
    {
        EnumWindows((h, _) =>
        {
            GetWindowThreadProcessId(h, out var pid);
            if (pid != _pid || !IsWindowVisible(h)) return true;
            var cls = new StringBuilder(64);
            GetClassName(h, cls, cls.Capacity);
            if (cls.ToString() != "#32770") return true; // not a dialog

            Seen.Add(ReadBody(h));
            SendMessage(h, WM_COMMAND, new IntPtr(AnswerYes ? IDYES : IDNO), IntPtr.Zero);
            SendMessage(h, WM_COMMAND, new IntPtr(IDOK), IntPtr.Zero); // OK-only boxes
            return false;
        }, IntPtr.Zero);
    }

    private static string ReadBody(IntPtr dialog)
    {
        var text = new StringBuilder();
        var child = IntPtr.Zero;
        while ((child = FindWindowEx(dialog, child, "Static", null)) != IntPtr.Zero)
        {
            var buf = new StringBuilder(1024);
            SendMessage(child, WM_GETTEXT, new IntPtr(buf.Capacity), buf);
            if (buf.Length > 0) text.Append(buf).Append(' ');
        }
        return text.ToString().Trim();
    }

    public void Dispose() => _timer.Stop();
}

/// <summary>Types into the vault password prompt when it appears.</summary>
public sealed class PasswordPromptWatcher : IDisposable
{
    private readonly DispatcherTimer _timer;
    private readonly Queue<string> _answers;

    /// <summary>How many times the prompt has been filled.</summary>
    public int Fills { get; private set; }

    /// <summary>True once the prompt has shown an inline error.</summary>
    public bool SawError { get; private set; }

    public PasswordPromptWatcher(params string[] answersInOrder) => (_answers, _timer) =
        (new Queue<string>(answersInOrder),
         new DispatcherTimer(DispatcherPriority.Send) { Interval = TimeSpan.FromMilliseconds(120) });

    public void Start()
    {
        _timer.Tick += (_, _) => Sweep();
        _timer.Start();
    }

    private void Sweep()
    {
        foreach (var w in Application.Current.Windows.OfType<PasswordPromptWindow>().ToList())
        {
            if (!w.IsLoaded) continue;
            var box = (System.Windows.Controls.PasswordBox)w.FindName("PasswordInput");
            var err = (System.Windows.Controls.TextBlock)w.FindName("ErrorText");
            if (err.Visibility == Visibility.Visible) SawError = true;
            // Already filled and waiting on us to submit again? Only act on an empty box.
            if (box.Password.Length > 0) continue;
            if (_answers.Count == 0) { w.DialogResult = false; continue; }
            box.Password = _answers.Dequeue();
            Fills++;
            Submit(w);
        }
    }

    /// <summary>The Unlock button is the dialog's default button.</summary>
    private static void Submit(DependencyObject root)
    {
        for (var i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = System.Windows.Media.VisualTreeHelper.GetChild(root, i);
            if (child is System.Windows.Controls.Button { IsDefault: true } b)
            {
                b.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                return;
            }
            Submit(child);
        }
    }

    public void Dispose() => _timer.Stop();
}

/// <summary>
/// Completes the real recovery-key window without displaying it to a person.
/// The production window still owns validation and button enabling.
/// </summary>
public sealed class RecoveryKeyWindowWatcher : IDisposable
{
    private readonly DispatcherTimer _timer = new(DispatcherPriority.Send)
    {
        Interval = TimeSpan.FromMilliseconds(60),
    };
    private readonly string _recoveryPassword;
    private bool _completed;

    public RecoveryKeyWindowWatcher(string recoveryPassword)
    {
        _recoveryPassword = recoveryPassword;
        _timer.Tick += (_, _) => Sweep();
        _timer.Start();
    }

    private void Sweep()
    {
        if (_completed) return;
        var window = Application.Current.Windows.OfType<RecoveryKeyWindow>()
            .FirstOrDefault(candidate => candidate.IsLoaded);
        if (window is null) return;

        ((System.Windows.Controls.PasswordBox)window.FindName("KeyInput")).Password =
            _recoveryPassword;
        ((System.Windows.Controls.Button)window.FindName("ReenrolButton")).RaiseEvent(
            new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        _completed = true;
    }

    public void Dispose() => _timer.Stop();
}
