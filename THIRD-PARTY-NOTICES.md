# Third-party notices

This inventory records the package versions and licence material found in the
current restore for the Windows x64 self-contained application. The copied
package text is kept under [`LICENSES`](LICENSES/). This is a source inventory;
the final published executable and its complete contents still need to be
checked for each release.

## .NET runtime and service controller

The application publishes with `Microsoft.NETCore.App.Runtime.win-x64`
10.0.16 and `Microsoft.WindowsDesktop.App.Runtime.win-x64` 10.0.16. The package
metadata identifies MIT. The package-provided MIT text is copied as:

- [`LICENSES/DotNet-Runtime-10.0.16-LICENSE.txt`](LICENSES/DotNet-Runtime-10.0.16-LICENSE.txt)
- [`LICENSES/WindowsDesktop-Runtime-10.0.16-LICENSE.txt`](LICENSES/WindowsDesktop-Runtime-10.0.16-LICENSE.txt)

The SDK 10.0.405 Windows archive supplies the [.NET Library License](LICENSES/DotNet-Library-License-10.0.16.txt).
[ServiceController](https://www.nuget.org/packages/System.ServiceProcess.ServiceController/10.0.16)
and its dependency [EventLog](https://www.nuget.org/packages/System.Diagnostics.EventLog/10.0.16)
are MIT packages from the same [source revision](https://github.com/dotnet/dotnet/tree/70751fcf866e05a69b085a8d9e233b5da81aef80)
as the [runtime](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-x64/10.0.16)
and [desktop runtime](https://www.nuget.org/packages/Microsoft.WindowsDesktop.App.Runtime.win-x64/10.0.16).
Their third-party notice files match the [runtime notices](LICENSES/DotNet-Runtime-10.0.16-THIRD-PARTY-NOTICES.txt) byte for byte.

## Windows SDK .NET targeting package and WinRT runtime

The restore contains `Microsoft.Windows.SDK.NET.Ref` 10.0.26100.87. Its nuspec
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
SDK version 10.0.26100.0; the locked NuGet package is 10.0.26100.87 and its
licence URL is an unversioned Microsoft short link. The NuGet package has no
local licence text, and this inventory does not establish that the local SDK
licence text and the short link's current document are identical.

Microsoft's [Windows SDK redistribution list](https://learn.microsoft.com/en-us/legal/windows-sdk/redist)
describes redistribution of unmodified package files to call WinRT APIs.
It explicitly names net6.0 and net8.0 paths. This targeting pack uses lib/net9.0.
Confirm coverage of this layout under the linked terms before distribution.

The package's `WinRT.Runtime.dll` reports product version
`2.3.1.54291+ff5227a4ffca06dfa6de8ca0a5c127c04f294291`. That commit is in
Microsoft's [C#/WinRT repository](https://github.com/microsoft/CsWinRT/tree/ff5227a4ffca06dfa6de8ca0a5c127c04f294291),
whose license is MIT; a copy of that source commit's `LICENSE` is included at
[`LICENSES/CsWinRT-ff5227a4-LICENSE.txt`](LICENSES/CsWinRT-ff5227a4-LICENSE.txt).
The `Microsoft.Windows.SDK.NET.dll` package binary reports a different product
version and commit. This inventory does not attribute that binary to the
C#/WinRT commit.

## Bundled fonts

The embedded Archivo and IBM Plex font files carry SIL Open Font License
copies in `src/VaultDrop/Fonts/OFL-ArchivoBlack.txt` and
`src/VaultDrop/Fonts/OFL-IBMPlex.txt`. Those existing files are the font
licence copies; they are not duplicated here.
