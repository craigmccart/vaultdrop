using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace VaultDrop.Core.Broker;

[SupportedOSPlatform("windows")]
internal static class PrivilegedDirectoryPolicy
{
    public const string SecurityDescriptor = "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    public static void Validate(string securityDescriptor)
    {
        RawSecurityDescriptor descriptor;
        try { descriptor = new RawSecurityDescriptor(securityDescriptor); }
        catch (Exception ex) when (ex is ArgumentException or PlatformNotSupportedException)
        {
            throw new UnauthorizedAccessException("The privileged directory security descriptor is invalid.", ex);
        }

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        if (descriptor.Owner is null || !descriptor.Owner.Equals(system)
            || !descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent)
            || !descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected)
            || descriptor.DiscretionaryAcl is null
            || descriptor.DiscretionaryAcl.Count != 2)
            throw new UnauthorizedAccessException(
                "The privileged directory is not protected and owned by LocalSystem.");

        var systemSeen = false;
        var administratorsSeen = false;
        foreach (GenericAce genericAce in descriptor.DiscretionaryAcl)
        {
            if (genericAce is not CommonAce ace
                || ace.AceQualifier != AceQualifier.AccessAllowed
                || ace.IsInherited
                || ace.AccessMask != (int)FileSystemRights.FullControl
                || ace.AceFlags != (AceFlags.ContainerInherit | AceFlags.ObjectInherit))
                throw new UnauthorizedAccessException(
                    "The privileged directory grants access outside the approved policy.");

            if (ace.SecurityIdentifier.Equals(system) && !systemSeen) systemSeen = true;
            else if (ace.SecurityIdentifier.Equals(administrators) && !administratorsSeen) administratorsSeen = true;
            else
                throw new UnauthorizedAccessException(
                    "The privileged directory grants access outside the approved policy.");
        }

        if (!systemSeen || !administratorsSeen)
            throw new UnauthorizedAccessException(
                "The privileged directory is missing a required LocalSystem or Administrators rule.");
    }

    public static void ValidateFile(string securityDescriptor)
    {
        RawSecurityDescriptor descriptor;
        try { descriptor = new RawSecurityDescriptor(securityDescriptor); }
        catch (Exception ex) when (ex is ArgumentException or PlatformNotSupportedException)
        {
            throw new UnauthorizedAccessException("The privileged file security descriptor is invalid.", ex);
        }

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        if (descriptor.Owner is null || !descriptor.Owner.Equals(system)
            || !descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent)
            || descriptor.DiscretionaryAcl is null
            || descriptor.DiscretionaryAcl.Count != 2)
            throw new UnauthorizedAccessException("The privileged file is not owned by LocalSystem.");

        var systemSeen = false;
        var administratorsSeen = false;
        foreach (GenericAce genericAce in descriptor.DiscretionaryAcl)
        {
            if (genericAce is not CommonAce ace
                || ace.AceQualifier != AceQualifier.AccessAllowed
                || ace.AccessMask != (int)FileSystemRights.FullControl
                || (ace.AceFlags != AceFlags.None && ace.AceFlags != AceFlags.Inherited))
                throw new UnauthorizedAccessException(
                    "The privileged file grants access outside the approved policy.");

            if (ace.SecurityIdentifier.Equals(system) && !systemSeen) systemSeen = true;
            else if (ace.SecurityIdentifier.Equals(administrators) && !administratorsSeen) administratorsSeen = true;
            else
                throw new UnauthorizedAccessException(
                    "The privileged file grants access outside the approved policy.");
        }

        if (!systemSeen || !administratorsSeen)
            throw new UnauthorizedAccessException(
                "The privileged file is missing a required LocalSystem or Administrators rule.");
    }
}
