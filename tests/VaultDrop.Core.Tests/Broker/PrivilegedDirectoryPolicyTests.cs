using System.Security.AccessControl;
using System.Runtime.Versioning;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

[SupportedOSPlatform("windows")]
public sealed class PrivilegedDirectoryPolicyTests
{
    private const string Approved =
        "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    [Fact]
    public void Validate_AcceptsOnlyTheProtectedSystemOwnedDescriptor()
    {
        PrivilegedDirectoryPolicy.Validate(Approved);
    }

    [Theory]
    [InlineData("O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")]
    [InlineData("O:SYG:SYD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")]
    [InlineData("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)")]
    [InlineData("O:SYG:SYD:PAI(A;OICI;FR;;;SY)(A;OICI;FA;;;BA)")]
    public void Validate_RejectsDescriptorsThatCouldBeReclaimedOrReadByAUser(string sddl)
    {
        Assert.Throws<UnauthorizedAccessException>(() => PrivilegedDirectoryPolicy.Validate(sddl));
    }

    [Fact]
    public void SecurityDescriptor_UsesTheSamePolicyThatValidationRequires()
    {
        var descriptor = new RawSecurityDescriptor(PrivilegedDirectoryPolicy.SecurityDescriptor);

        PrivilegedDirectoryPolicy.Validate(
            descriptor.GetSddlForm(AccessControlSections.All));
    }

    [Theory]
    [InlineData("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("O:SYG:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)")]
    public void ValidateFile_AcceptsOnlySystemOwnedFilesInheritedFromOrMatchingTheSecureDirectory(string sddl)
    {
        PrivilegedDirectoryPolicy.ValidateFile(sddl);
    }

    [Theory]
    [InlineData("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")]
    [InlineData("O:SYG:SYD:P(A;;FR;;;SY)(A;;FA;;;BA)")]
    public void ValidateFile_RejectsFilesAnOrdinaryUserCouldReadOrReclaim(string sddl)
    {
        Assert.Throws<UnauthorizedAccessException>(() => PrivilegedDirectoryPolicy.ValidateFile(sddl));
    }
}
