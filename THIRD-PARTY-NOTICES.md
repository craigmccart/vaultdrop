# Third-party notices

This inventory records the package versions and licence material found in the
current restore for the Windows x64 self-contained application. The copied
package text is kept under [`LICENSES`](LICENSES/). This is a source inventory;
the final published executable and its complete contents still need to be
checked for each release.

## .NET runtime and service controller

The application publishes with `Microsoft.NETCore.App.Runtime.win-x64`
8.0.31 and `Microsoft.WindowsDesktop.App.Runtime.win-x64` 8.0.31. The package
metadata identifies MIT. The package-provided MIT text is copied as:

- [`LICENSES/DotNet-Runtime-8.0.31-LICENSE.txt`](LICENSES/DotNet-Runtime-8.0.31-LICENSE.txt)
- [`LICENSES/WindowsDesktop-Runtime-8.0.31-LICENSE.txt`](LICENSES/WindowsDesktop-Runtime-8.0.31-LICENSE.txt)

The machine used for this inventory has the .NET 8.0.31 runtimes installed.
Its shared .NET install root contains `C:\Program Files\dotnet\LICENSE.txt`
with Microsoft .NET Library License text. A copy is included at
[`LICENSES/DotNet-Library-License-8.0.31.txt`](LICENSES/DotNet-Library-License-8.0.31.txt).
Microsoft's [runtime licensing-assets guidance](https://github.com/dotnet/runtime/blob/main/docs/project/licensing-assets.md)
distinguishes NuGet package licences from product distributions and points to
the [official .NET Library License terms](https://dotnet.microsoft.com/en-us/dotnet_library_license.htm)
for Windows product distributions.

The solution also references `System.ServiceProcess.ServiceController` 8.0.1.
Its package metadata identifies MIT. Its `LICENSE.TXT` has the same SHA-256
as the .NET runtime package's `LICENSE.TXT`, so that identical copy is included
above. The two packages' `THIRD-PARTY-NOTICES.TXT` files also have the same
SHA-256; one unmodified copy is included at
[`LICENSES/DotNet-Runtime-8.0.31-THIRD-PARTY-NOTICES.txt`](LICENSES/DotNet-Runtime-8.0.31-THIRD-PARTY-NOTICES.txt).

Package source links: [runtime package](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-x64/8.0.31),
[Windows Desktop runtime package](https://www.nuget.org/packages/Microsoft.WindowsDesktop.App.Runtime.win-x64/8.0.31),
and [ServiceController package](https://www.nuget.org/packages/System.ServiceProcess.ServiceController/8.0.1).
The runtime package nuspec points to the `dotnet/runtime` source commit
`1219a42122cf5190c7f512850557e38c422430dc`; Windows Desktop points to
`dotnet/windowsdesktop` commit `337963009d48a3016b50172b451b4e80f78791a7`;
ServiceController points to `dotnet/runtime` commit
`81cabf2857a01351e5ab578947c7403a5b128ad1`.

## Windows SDK .NET targeting package and WinRT runtime

The restore contains `Microsoft.Windows.SDK.NET.Ref` 10.0.26100.84. Its nuspec
requires license acceptance and points to Microsoft's
[Windows SDK license terms](https://aka.ms/WinSDKLicenseURL); the package
contains no local licence or third-party notice text file. The project
references `Microsoft.Windows.SDK.NET.dll` and `WinRT.Runtime.dll` from this
package with copy-local enabled.

The installed Windows SDK 10.0.26100.0 provides `sdk_license.rtf` and
`sdk_third_party_notices.rtf` under its `Licenses` directory. Readable text
copies are included as
[`LICENSES/Windows-SDK-10.0.26100.0-License.txt`](LICENSES/Windows-SDK-10.0.26100.0-License.txt)
and
[`LICENSES/Windows-SDK-10.0.26100.0-Third-Party-Notices.txt`](LICENSES/Windows-SDK-10.0.26100.0-Third-Party-Notices.txt).
They were converted from the installed RTF files. The SDK third-party file
does not contain a `WinRT` or `CsWinRT` entry. The local licence copy is from
SDK version 10.0.26100.0; the locked NuGet package is 10.0.26100.84 and its
licence URL is an unversioned Microsoft short link. The NuGet package has no
local licence text, and this inventory does not establish that the local SDK
licence text and the short link's current document are identical.

Microsoft's [Windows SDK redistribution list](https://learn.microsoft.com/en-us/legal/windows-sdk/redist)
names both `lib/net8.0/Microsoft.Windows.SDK.NET.dll` and
`lib/net8.0/WinRT.Runtime.dll` in the section for files from the
`Microsoft.Windows.SDK.NET.Ref` NuGet package. That page states that the listed
package files may be distributed unmodified as part of a program, subject to
the SDK licence terms. Refer to the linked terms for the full conditions.

The package's `WinRT.Runtime.dll` reports product version
`2.2.0.48161+8649ee3eeb2445ca2a36d80d878ef60b96a6c65d`. That commit is in
Microsoft's [C#/WinRT repository](https://github.com/microsoft/CsWinRT/tree/8649ee3eeb2445ca2a36d80d878ef60b96a6c65d),
whose license is MIT; a copy of that source commit's `LICENSE` is included at
[`LICENSES/CsWinRT-8649ee3e-LICENSE.txt`](LICENSES/CsWinRT-8649ee3e-LICENSE.txt).
The `Microsoft.Windows.SDK.NET.dll` package binary reports a different product
version and commit. This inventory does not attribute that binary to the
C#/WinRT commit.

## Bundled fonts

The embedded Archivo and IBM Plex font files carry SIL Open Font License
copies in `src/VaultDrop/Fonts/OFL-ArchivoBlack.txt` and
`src/VaultDrop/Fonts/OFL-IBMPlex.txt`. Those existing files are the font
licence copies; they are not duplicated here.
