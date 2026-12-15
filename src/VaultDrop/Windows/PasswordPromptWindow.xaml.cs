using System.Security;
using System.Windows;

namespace VaultDrop.Windows;

public partial class PasswordPromptWindow : Window
{
    public SecureString? Result { get; private set; }

    public PasswordPromptWindow(string title, string message)
    {
        InitializeComponent();
        HeaderText.Text = title;
        MessageText.Text = message;
        Loaded += (_, _) => PasswordInput.Focus();
    }

    public void ShowError(string text)
    {
        ErrorText.Text = text;
        ErrorText.Visibility = Visibility.Visible;
        PasswordInput.Clear();
        PasswordInput.Focus();
    }

    private void OnUnlock(object sender, RoutedEventArgs e)
    {
        Result = PasswordInput.SecurePassword;
        DialogResult = true;
    }
}
