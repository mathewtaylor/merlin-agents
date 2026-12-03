using System.Text;
using Merlin.Agent.Core.Platform;
using Xunit;

namespace Merlin.Agent.Core.Tests;

/// <summary>
/// The child process's standard output is decoded with the encoding the caller names.
/// </summary>
/// <remarks>
/// <b>The defect this guards:</b> osquery writes UTF-8, and on Windows the default decoder is the
/// console's OEM code page, so "Intel® Rapid Storage" reached Merlin as "Intel┬« Rapid Storage".
/// The child here writes the two raw UTF-8 bytes of ® (C2 AE). Decoded as UTF-8 they are one ®;
/// decoded as Latin-1 they are "Â®" — so the pair of assertions proves the encoding parameter is
/// what decides the result, on any machine, whatever its own default happens to be.
/// </remarks>
public sealed class ProcessOutputEncodingTests
{
    [Fact]
    public void StandardOutputIsDecodedWithTheEncodingTheCallerNames()
    {
        // printf's octal escapes emit exact bytes; cmd.exe has no equally plain way to, and the
        // decoding path under test is the same code on every platform.
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string[] arguments = ["-c", @"printf 'Intel\302\256 Rapid Storage'"];

        ProcessOutcome utf8 = ProcessRunner.Run(
            "/bin/sh", arguments, TimeSpan.FromSeconds(30), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        ProcessOutcome latin1 = ProcessRunner.Run("/bin/sh", arguments, TimeSpan.FromSeconds(30), Encoding.Latin1);

        Assert.True(utf8.Succeeded);
        Assert.Equal("Intel® Rapid Storage", utf8.StandardOutput);
        Assert.Equal("IntelÂ® Rapid Storage", latin1.StandardOutput);
    }
}
