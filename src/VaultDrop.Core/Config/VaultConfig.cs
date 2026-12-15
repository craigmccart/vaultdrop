namespace VaultDrop.Core.Config;

public sealed class VaultConfig
{
    public string? VhdPath { get; set; }
    public string? PendingRecoveryDeliveryId { get; set; }
    public int AutoLockMinutes { get; set; } = 5;
    public bool MoveInsteadOfCopy { get; set; }
    public bool MinimiseToTray { get; set; } = true;

    /// <summary>Until when the static host-protection warnings stay hidden.
    /// The signature records WHICH warnings were accepted: if the posture
    /// changes in any way, the snooze is void and the warnings return.</summary>
    public DateTime? HostWarningsSnoozedUntilUtc { get; set; }
    public string? HostWarningsSnoozedSignature { get; set; }
}
