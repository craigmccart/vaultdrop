using System.Windows;

namespace VaultDrop.Windows;

public enum RecoveryChoice { UnlockOnly, ReenrolWindowsHello }

public partial class RecoveryKeyWindow : Window
{
    public RecoveryChoice Choice { get; private set; }
    public string RecoveryPassword { get; private set; } = "";

    public RecoveryKeyWindow()
    {
        InitializeComponent();
        Loaded += (_, _) => KeyInput.Focus();
    }

    private void OnChanged(object sender, RoutedEventArgs e)
    {
        var digits = KeyInput.Password.Count(char.IsAsciiDigit);
        var valid = digits == 48 && KeyInput.Password.All(c => char.IsAsciiDigit(c) || c is '-' or ' ');
        UnlockOnlyButton.IsEnabled = ReenrolButton.IsEnabled = valid;
        Hint.Text = valid ? "Recovery key format looks complete." : $"{digits} of 48 digits entered.";
    }

    public void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }

    public void ClearRecoveryPassword() => RecoveryPassword = "";

    private void OnUnlockOnly(object sender, RoutedEventArgs e) => Finish(RecoveryChoice.UnlockOnly);
    private void OnReenrol(object sender, RoutedEventArgs e) => Finish(RecoveryChoice.ReenrolWindowsHello);

    private void Finish(RecoveryChoice choice)
    {
        Choice = choice;
        RecoveryPassword = KeyInput.Password;
        KeyInput.Clear();
        DialogResult = true;
    }
}
