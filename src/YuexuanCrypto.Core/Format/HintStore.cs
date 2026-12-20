using System.Security.Cryptography;
using System.Text;
using YuexuanCrypto.Core.Crypto;

namespace YuexuanCrypto.Core.Format;

/// <summary>
/// 密码提示区：位于加密头之后的可选明文旁路，经软件因子混淆。
/// 无密码、无本软件则无法还原；本软件可在解密前展示。
/// </summary>
public static class HintStore
{
    // 布局: marker "YXH1"(4) + len u32 + obfuscated bytes
    private static readonly byte[] Marker = "YXH1"u8.ToArray();

    /// <summary>
    /// 提示区编码后的硬上限（含 marker 与长度字段）。
    /// 解密侧据此拒绝异常容器头，写入侧必须同样校验，否则会写出自己都解不开的容器。
    /// </summary>
    public const int MaxEncodedBytes = 4096;

    public static byte[] Encode(string? hint)
    {
        if (string.IsNullOrWhiteSpace(hint))
        {
            return [];
        }
        var obfuscated = HintCodec.Obfuscate(hint!);
        var data = Encoding.UTF8.GetBytes(obfuscated);
        var output = new byte[4 + 4 + data.Length];
        if (output.Length > MaxEncodedBytes)
        {
            throw new ArgumentException($"密码提示过长，最多约 {MaxEncodedBytes / 4 * 3} 个字符。", nameof(hint));
        }
        Marker.CopyTo(output, 0);
        BitConverter.TryWriteBytes(output.AsSpan(4, 4), data.Length);
        data.CopyTo(output, 8);
        return output;
    }

    public static string? Decode(ReadOnlySpan<byte> blob)
    {
        if (blob.Length < 8)
        {
            return null;
        }
        if (!blob[..4].SequenceEqual(Marker))
        {
            return null;
        }
        int len = BitConverter.ToInt32(blob.Slice(4, 4));
        // 用 long 比较，避免 8 + len 在 int 上溢出后绕过长度检查
        if (len < 0 || (long)len + 8 > blob.Length)
        {
            return null;
        }
        var obfuscated = Encoding.UTF8.GetString(blob.Slice(8, len));
        return HintCodec.Deobfuscate(obfuscated);
    }
}
