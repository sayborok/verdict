using System.Runtime.InteropServices;

namespace Verdict.ClientSdk;

/// <summary>
/// C-ABI entry points enabling NativeAOT compilation (dotnet publish -r win-x64 /p:PublishAot=true)
/// so C++ / Unreal / Godot games can integrate Verdict.ClientSdk as a native DLL.
/// </summary>
public static class NativeExports
{
    private static AntiCheatClient? _client;

    [UnmanagedCallersOnly(EntryPoint = "ac_initialize")]
    public static int Initialize(nint serverUrlUtf8, nint sharedSecretUtf8)
    {
        try
        {
            var url = Marshal.PtrToStringUTF8(serverUrlUtf8);
            var secret = Marshal.PtrToStringUTF8(sharedSecretUtf8);
            if (string.IsNullOrWhiteSpace(url) || string.IsNullOrWhiteSpace(secret))
            {
                return -1;
            }

            _client?.Dispose();
            _client = new AntiCheatClient(new AntiCheatClientOptions(new Uri(url), secret));
            return 0;
        }
        catch
        {
            return -2;
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "ac_get_hwid")]
    public static int GetCompositeHwid(nint outBuffer, int bufferLength)
    {
        try
        {
            if (_client is null || outBuffer == nint.Zero || bufferLength < 65)
            {
                return -1;
            }

            var profile = _client.GetHardwareProfileAsync().GetAwaiter().GetResult();
            var bytes = System.Text.Encoding.UTF8.GetBytes(profile.CompositeHwid);
            var copyLen = Math.Min(bytes.Length, bufferLength - 1);
            Marshal.Copy(bytes, 0, outBuffer, copyLen);
            Marshal.WriteByte(outBuffer, copyLen, 0);
            return copyLen;
        }
        catch
        {
            return -2;
        }
    }

    [UnmanagedCallersOnly(EntryPoint = "ac_shutdown")]
    public static void Shutdown()
    {
        _client?.Dispose();
        _client = null;
    }
}
