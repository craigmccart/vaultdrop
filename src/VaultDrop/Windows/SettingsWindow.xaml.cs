using System.IO;
using System.Windows;
using VaultDrop.Core.Config;

namespace VaultDrop.Windows;

public partial class SettingsWindow : Window
{
    private readonly ConfigStore _store;
    private readonly VaultConfig _config;

    public SettingsWindow(ConfigStore store, VaultConfig config)
    {
        InitializeComponent();
        (_store, _config) = (store, config);
        AutoLockSlider.Value = config.AutoLockMinutes;
        MoveDefault.IsChecked = config.MoveInsteadOfCopy;
        TrayToggle.IsChecked = config.MinimiseToTray;
        VaultPathText.Text = config.VhdPath;
        AboutText.Text = $"VaultDrop {Core.Broker.ProductBuild.Label}  /  x64";
        UpdateLabel();
    }

    private void OnSliderChanged(object sender, RoutedPropertyChangedEventArgs<double> e) => UpdateLabel();

    private void UpdateLabel()
    {
        if (AutoLockLabel is null) return; // fires during InitializeComponent
        var m = (int)AutoLockSlider.Value;
        AutoLockLabel.Text = $"Auto-lock after {m} minute{(m == 1 ? "" : "s")} of inactivity";
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        var updated = new VaultConfig
        {
            VhdPath = _config.VhdPath,
            PendingRecoveryDeliveryId = _config.PendingRecoveryDeliveryId,
            AutoLockMinutes = (int)AutoLockSlider.Value,
            MoveInsteadOfCopy = MoveDefault.IsChecked == true,
            MinimiseToTray = TrayToggle.IsChecked == true,
            HostWarningsSnoozedUntilUtc = _config.HostWarningsSnoozedUntilUtc,
            HostWarningsSnoozedSignature = _config.HostWarningsSnoozedSignature,
        };
        try { _store.Save(updated); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, $"Settings could not be saved: {ex.Message}",
                "VaultDrop settings", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        _config.AutoLockMinutes = updated.AutoLockMinutes;
        _config.MoveInsteadOfCopy = updated.MoveInsteadOfCopy;
        _config.MinimiseToTray = updated.MinimiseToTray;
        DialogResult = true;
    }
}
