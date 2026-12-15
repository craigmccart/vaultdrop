using VaultDrop.Core.Files;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace VaultDrop.Core.Tests;

public class CopyServiceTests : IDisposable
{
    private readonly string _src = Directory.CreateTempSubdirectory("vdsrc").FullName;
    private readonly string _dst = Directory.CreateTempSubdirectory("vddst").FullName;
    public void Dispose() { Directory.Delete(_src, true); Directory.Delete(_dst, true); }

    private string MakeFile(string relative, string content)
    {
        var p = Path.Combine(_src, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, content);
        return p;
    }

    private static void MakeHardLink(string linkPath, string existingPath)
    {
        if (!CreateHardLink(linkPath, existingPath, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    private sealed class ThrowAfterStream(Stream inner, int bytesBeforeFailure) : Stream
    {
        private int _remaining = bytesBeforeFailure;

        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() => inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_remaining <= 0) throw new IOException("Injected read failure.");
            var read = inner.Read(buffer, offset, Math.Min(count, _remaining));
            _remaining -= read;
            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (_remaining <= 0) throw new IOException("Injected read failure.");
            var read = await inner.ReadAsync(buffer[..Math.Min(buffer.Length, _remaining)],
                cancellationToken);
            _remaining -= read;
            return read;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync();
            GC.SuppressFinalize(this);
        }
    }

    [Fact]
    public async Task Copy_SingleFile_VerifiedAndSourceKept()
    {
        var f = MakeFile("codes.txt", "2fa backup codes");
        var results = await new CopyService().CopyAsync([f], _dst, move: false);
        var r = Assert.Single(results);
        Assert.True(r.Verified);
        Assert.False(r.SourceDeleted);
        Assert.True(File.Exists(f));
        Assert.Equal("2fa backup codes", File.ReadAllText(Path.Combine(_dst, "codes.txt")));
    }

    [Fact]
    public async Task Copy_NameCollision_GetsSuffixNotOverwrite()
    {
        File.WriteAllText(Path.Combine(_dst, "codes.txt"), "existing");
        var f = MakeFile("codes.txt", "new");
        var r = (await new CopyService().CopyAsync([f], _dst, false)).Single();
        Assert.EndsWith("codes (2).txt", r.Dest);
        Assert.Equal("existing", File.ReadAllText(Path.Combine(_dst, "codes.txt")));
    }

    [Fact]
    public async Task Copy_SourceAlreadyInsideDestination_IsRejectedWithoutMakingAnotherCopy()
    {
        var source = Path.Combine(_dst, "already-secured.txt");
        File.WriteAllText(source, "secret");

        var result = Assert.Single(await new CopyService().CopyAsync([source], _dst, move: false));

        Assert.False(result.Verified);
        Assert.NotNull(result.Error);
        Assert.Single(Directory.GetFiles(_dst));
        Assert.Equal("secret", File.ReadAllText(source));
    }

    [Fact]
    public async Task Copy_SourceDirectorySymlink_IsRejectedWithoutFollowingIt()
    {
        var outside = Directory.CreateTempSubdirectory("vdoutside");
        try
        {
            File.WriteAllText(Path.Combine(outside.FullName, "outside.txt"), "plaintext");
            var link = Path.Combine(_src, "linked-folder");
            Directory.CreateSymbolicLink(link, outside.FullName);

            var result = Assert.Single(await new CopyService().CopyAsync([link], _dst, move: false));

            Assert.False(result.Verified);
            Assert.Contains("link", result.Error!, StringComparison.OrdinalIgnoreCase);
            Assert.Empty(Directory.GetFiles(_dst, "*", SearchOption.AllDirectories));
        }
        finally { outside.Delete(recursive: true); }
    }

    [Fact]
    public async Task Copy_DestinationDirectorySymlink_CannotRedirectPlaintextOutsideTheVault()
    {
        var outside = Directory.CreateTempSubdirectory("vdoutside");
        try
        {
            MakeFile(@"docs\codes.txt", "sensitive");
            Directory.CreateSymbolicLink(Path.Combine(_dst, "docs"), outside.FullName);

            var result = Assert.Single(await new CopyService().CopyAsync(
                [Path.Combine(_src, "docs")], _dst, move: false));

            Assert.False(result.Verified);
            Assert.Contains("link", result.Error!, StringComparison.OrdinalIgnoreCase);
            Assert.False(File.Exists(Path.Combine(outside.FullName, "codes.txt")));
        }
        finally { outside.Delete(recursive: true); }
    }

    [Fact]
    public async Task Copy_VaultContainerItself_IsRejected()
    {
        var vhd = MakeFile("vault.vhdx", "container");

        var result = Assert.Single(await new CopyService().CopyAsync(
            [vhd], _dst, move: false, forbiddenPath: vhd));

        Assert.False(result.Verified);
        Assert.Contains("vault file", result.Error!, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.GetFiles(_dst));
    }

    [Fact]
    public async Task Copy_HardLinkToVaultContainer_IsRejectedByFileIdentity()
    {
        var vhd = MakeFile("vault.vhdx", "container");
        var alias = Path.Combine(_src, "backup-codes.txt");
        MakeHardLink(alias, vhd);

        var result = Assert.Single(await new CopyService().CopyAsync(
            [alias], _dst, move: false, forbiddenPath: vhd));

        Assert.False(result.Verified);
        Assert.Contains("vault file", result.Error!, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.GetFiles(_dst, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Copy_FolderContainingHardLinkToVaultContainer_RejectsThatEntry()
    {
        var vhd = MakeFile("vault.vhdx", "container");
        var folder = Path.Combine(_src, "drop");
        Directory.CreateDirectory(folder);
        MakeHardLink(Path.Combine(folder, "codes.txt"), vhd);

        var result = Assert.Single(await new CopyService().CopyAsync(
            [folder], _dst, move: false, forbiddenPath: vhd));

        Assert.False(result.Verified);
        Assert.Contains("vault file", result.Error!, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.GetFiles(_dst, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Copy_Folder_PreservesStructure()
    {
        MakeFile(@"docs\a.txt", "a");
        MakeFile(@"docs\sub\b.txt", "b");
        var results = await new CopyService().CopyAsync([Path.Combine(_src, "docs")], _dst, false);
        Assert.Equal(2, results.Count);
        Assert.True(File.Exists(Path.Combine(_dst, "docs", "a.txt")));
        Assert.True(File.Exists(Path.Combine(_dst, "docs", "sub", "b.txt")));
    }

    [Fact]
    public async Task Move_DeletesSourceOnlyAfterVerify_AndPrunesEmptyDirs()
    {
        MakeFile(@"docs\a.txt", "a");
        var results = await new CopyService().CopyAsync([Path.Combine(_src, "docs")], _dst, move: true);
        Assert.All(results, r => Assert.True(r.SourceDeleted));
        Assert.False(Directory.Exists(Path.Combine(_src, "docs")));
    }

    [Fact]
    public async Task Move_LockedSourceFile_ReportsLeftBehind()
    {
        var f = MakeFile("held.txt", "cannot delete me");
        using var hold = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.Read);
        var r = (await new CopyService().CopyAsync([f], _dst, move: true)).Single();
        Assert.True(r.Verified);          // copy still succeeded
        Assert.False(r.SourceDeleted);    // delete failed
        Assert.NotNull(r.Error);
    }

    [Fact]
    public async Task Copy_WhenReadFailsMidway_LeavesNoFinalOrTemporaryFileBehind()
    {
        var f = MakeFile("big.bin", new string('x', 200_000));
        var dest = Path.Combine(_dst, "big.bin");
        var copier = new CopyService(path =>
            new ThrowAfterStream(File.OpenRead(path), bytesBeforeFailure: 8_192));

        var r = Assert.Single(await copier.CopyAsync([f], _dst, move: false));

        Assert.False(r.Verified);
        Assert.NotNull(r.Error);
        Assert.False(File.Exists(dest), "a failed copy must not leave a file in the vault");
        Assert.Empty(Directory.GetFiles(_dst, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void MeasureBytes_SumsFilesAndFolders()
    {
        MakeFile("a.bin", "12345");
        MakeFile(@"d\b.bin", "123");
        var total = CopyService.MeasureBytes([Path.Combine(_src, "a.bin"), Path.Combine(_src, "d")]);
        Assert.Equal(8, total);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string fileName, string existingFileName,
        IntPtr securityAttributes);
}
