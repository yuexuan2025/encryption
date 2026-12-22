using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using YuexuanCrypto.Core.Crypto;
using YuexuanCrypto.Core.Format;
using YuexuanCrypto.Core.Security;

namespace YuexuanCrypto.Core.Pipeline;

public enum OperationStage
{
    Preparing,
    ReadingSource,
    Encrypting,
    Writing,
    Finalizing,
    Decrypting,
    Extracting,
    Completed,
    Cancelled
}

public sealed record ProgressReport(
    long BytesDone,
    long BytesTotal,
    int FilesDone,
    int FilesTotal,
    OperationStage Stage,
    double BytesPerSecond,
    TimeSpan Elapsed,
    TimeSpan? Eta,
    string? CurrentItem = null)
{
    public double Percent => BytesTotal <= 0 ? 0 : Math.Clamp(100.0 * BytesDone / BytesTotal, 0, 100);
}

public enum CryptoErrorCode
{
    None = 0,
    WrongPassword,
    Corrupted,
    IntegrityFailed,
    IoError,
    Cancelled,
    PathUnsafe,
    DiskSpace,
    SourceUnavailable,
    InvalidArgument,
    Unknown
}

public sealed class CryptoException : Exception
{
    public CryptoErrorCode Code { get; }

    public CryptoException(CryptoErrorCode code, string message, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
    }
}

public enum ConflictPolicy
{
    Ask,
    Overwrite,
    Skip,
    Rename
}

public sealed record SourceItem(string FullPath, string RelativePath, bool IsDirectory);

public sealed record EncryptRequest(
    IReadOnlyList<SourceItem> Items,
    string Password,
    string? Hint,
    string OutputPath)
{
    /// <summary>避免默认 ToString 把密码打进调试器、日志或异常信息。</summary>
    public override string ToString() =>
        $"EncryptRequest {{ Items = {Items.Count}, Hint = {(string.IsNullOrEmpty(Hint) ? "无" : "有")}, " +
        $"OutputPath = {OutputPath}, Password = *** }}";
}

public sealed record DecryptRequest(
    string ContainerPath,
    string Password,
    string OutputDirectory,
    ConflictPolicy ConflictPolicy = ConflictPolicy.Ask,
    Func<string, string, ConflictPolicy>? ConflictResolver = null)
{
    /// <summary>避免默认 ToString 把密码打进调试器、日志或异常信息。</summary>
    public override string ToString() =>
        $"DecryptRequest {{ ContainerPath = {ContainerPath}, OutputDirectory = {OutputDirectory}, " +
        $"Policy = {ConflictPolicy}, Password = *** }}";
}

public sealed record EncryptResult(string OutputPath, int FileCount, int DirectoryCount, long TotalBytes);

public sealed record DecryptResult(int FileCount, int DirectoryCount, int Skipped, int Renamed, long TotalBytes)
{
    /// <summary>逐个文件的跳过/失败原因，供界面原样展示给用户。</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];
}

/// <summary>采集目录/文件列表，规范化相对路径。</summary>
public static class SourceCollector
{
    /// <summary>单次收集的项目数上限，避免异常目录树把内存与容器头撑爆。</summary>
    public const int MaxEntryCount = 200_000;

    /// <summary>目录层级上限（相对根目录），防御异常深的目录树。</summary>
    public const int MaxDepth = 128;

    private static readonly EnumerationOptions EntryOptions = new()
    {
        RecurseSubdirectories = false,
        IgnoreInaccessible = false,
        AttributesToSkip = 0
    };

    public static List<SourceItem> Collect(IEnumerable<string> paths, CancellationToken ct)
    {
        var items = new List<SourceItem>();
        // 目录按容器内路径去重；文件按磁盘真实路径去重。
        // 多个不同来源对应同一容器内路径不能再静默丢弃，交给 EncryptPipeline 明确报错。
        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var path in paths)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            var full = Path.GetFullPath(path);
            if (File.Exists(full))
            {
                AddFile(items, seenFiles, full, Path.GetFileName(full));
            }
            else if (Directory.Exists(full))
            {
                try
                {
                    Walk(full, new DirectoryInfo(full).Name, items, seenDirs, seenFiles, ct);
                }
                catch (CryptoException)
                {
                    throw;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    throw new CryptoException(
                        CryptoErrorCode.SourceUnavailable,
                        $"无法读取目录：{full}（{ex.Message}）",
                        ex);
                }
            }
            else
            {
                throw new CryptoException(CryptoErrorCode.SourceUnavailable, $"找不到路径：{path}");
            }
        }

        return items;
    }

    /// <summary>逐层遍历目录：跳过符号链接/联接点，并限制层级与项目数。</summary>
    private static void Walk(
        string rootFull,
        string rootName,
        List<SourceItem> items,
        HashSet<string> seenDirs,
        HashSet<string> seenFiles,
        CancellationToken ct)
    {
        var stack = new Stack<(string Full, string Rel, int Depth)>();
        stack.Push((rootFull, "", 0));
        var found = false;

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (dirFull, dirRel, depth) = stack.Pop();
            if (depth > MaxDepth)
            {
                throw new CryptoException(
                    CryptoErrorCode.InvalidArgument,
                    $"目录层级超过上限（{MaxDepth} 层）：{dirRel}");
            }

            foreach (var entry in new DirectoryInfo(dirFull).EnumerateFileSystemInfos("*", EntryOptions))
            {
                ct.ThrowIfCancellationRequested();

                // 符号链接 / 目录联接可能指向目录以外或形成环，一律不纳入加密范围
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                found = true;
                var rel = dirRel.Length == 0 ? entry.Name : dirRel + "/" + entry.Name;
                if (entry is DirectoryInfo)
                {
                    AddDir(items, seenDirs, rootName + "/" + rel);
                    stack.Push((entry.FullName, rel, depth + 1));
                }
                else
                {
                    AddFile(items, seenFiles, entry.FullName, rootName + "/" + rel);
                }

                if (items.Count > MaxEntryCount)
                {
                    throw new CryptoException(
                        CryptoErrorCode.InvalidArgument,
                        $"项目数量超过上限（{MaxEntryCount} 项），请分批加密。");
                }
            }
        }

        // 空目录也保留
        if (!found)
        {
            AddDir(items, seenDirs, rootName);
        }
    }

    private static void AddFile(List<SourceItem> items, HashSet<string> seenFiles, string fullPath, string relative)
    {
        if (!PathGuard.TryNormalizeRelative(relative, out var norm))
        {
            throw new CryptoException(CryptoErrorCode.PathUnsafe, $"不安全的路径：{relative}");
        }
        if (seenFiles.Add(Path.GetFullPath(fullPath)))
        {
            items.Add(new SourceItem(fullPath, norm, false));
        }
    }

    private static void AddDir(List<SourceItem> items, HashSet<string> seenDirs, string relative)
    {
        if (!PathGuard.TryNormalizeRelative(relative, out var norm))
        {
            throw new CryptoException(CryptoErrorCode.PathUnsafe, $"不安全的路径：{relative}");
        }
        if (seenDirs.Add(norm))
        {
            items.Add(new SourceItem("", norm, true));
        }
    }
}

/// <summary>加密管道：流式分块，失败/取消删除 .part，绝不改动源文件。</summary>
public sealed class EncryptPipeline
{
    public async Task<EncryptResult> EncryptAsync(
        EncryptRequest request,
        IProgress<ProgressReport>? progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.Items.Count == 0)
        {
            throw new CryptoException(CryptoErrorCode.InvalidArgument, "没有可加密的项目。");
        }
        if (string.IsNullOrEmpty(request.Password))
        {
            throw new CryptoException(CryptoErrorCode.InvalidArgument, "密码不能为空。");
        }

        // 在创建任何输出文件之前完成路径规范化和冲突校验：
        // 重复路径、文件与文件夹同名、父路径是文件，都会让容器永远解不出来，必须当场拒绝。
        var items = NormalizeItems(request.Items);
        var fileItems = items.Where(i => !i.IsDirectory).ToList();

        // 提示块先编码并校验长度：超长提示会写出自己都解不开的容器，必须在建输出文件之前拒绝
        byte[] hintBlob;
        try
        {
            hintBlob = HintStore.Encode(request.Hint);
        }
        catch (ArgumentException ex)
        {
            throw new CryptoException(CryptoErrorCode.InvalidArgument, ex.Message, ex);
        }

        var outputFull = Path.GetFullPath(request.OutputPath);
        if (!outputFull.EndsWith(FormatConstants.ContainerExtension, StringComparison.OrdinalIgnoreCase))
        {
            outputFull += FormatConstants.ContainerExtension;
        }
        // 输出容器不能与任何输入文件重合：最终 File.Move 会直接覆盖源文件，
        // 源文件一旦被密文替换就无法恢复。目录加密收集出的文件同样参与比较。
        EnsureOutputIsSeparate(outputFull, items);

        // 临时文件名带本次操作标识：两个实例写同一输出路径时互不干扰，
        // 失败清理也只删自己的文件
        var partToken = Guid.NewGuid().ToString("N")[..8];
        var partPath = outputFull + "." + partToken + FormatConstants.PartExtension;

        long totalBytes = 0;
        var sizeByPath = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in fileItems)
        {
            long len = new FileInfo(item.FullPath).Length;
            sizeByPath[item.RelativePath] = len;
            totalBytes += len;
        }

        // 磁盘空间预检：容器 = 源数据 + 每块的 nonce/tag + 固定头 + footer + 清单余量
        try
        {
            var drive = new DriveInfo(Path.GetPathRoot(outputFull) ?? "C:\\");
            long overhead = EstimateContainerOverhead(totalBytes, FormatConstants.ChunkPlainSize, items.Count);
            long need = totalBytes > long.MaxValue - overhead ? long.MaxValue : totalBytes + overhead;
            if (drive.IsReady && drive.AvailableFreeSpace < need)
            {
                throw new CryptoException(
                    CryptoErrorCode.DiskSpace,
                    $"磁盘空间不足：需要约 {need / 1024.0 / 1024:F1} MB，可用 {drive.AvailableFreeSpace / 1024.0 / 1024:F1} MB。");
            }
        }
        catch (CryptoException)
        {
            throw;
        }
        catch
        {
            // 无法检测时继续，写入失败会报 IoError
        }

        // 参数、密码与路径冲突全部校验通过后再创建输出目录，
        // 被拒绝的请求不会在磁盘上留下空目录
        var outDir = Path.GetDirectoryName(outputFull);
        if (!string.IsNullOrEmpty(outDir))
        {
            try
            {
                Directory.CreateDirectory(outDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                throw new CryptoException(CryptoErrorCode.IoError, $"无法创建输出目录：{outDir}（{ex.Message}）", ex);
            }
        }

        var sw = Stopwatch.StartNew();
        long bytesDone = 0;
        int filesDone = 0;
        var stage = OperationStage.Preparing;

        void Report(string? current = null)
        {
            progress?.Report(new ProgressReport(
                bytesDone,
                totalBytes,
                filesDone,
                fileItems.Count,
                stage,
                sw.Elapsed.TotalSeconds <= 0 ? 0 : bytesDone / sw.Elapsed.TotalSeconds,
                sw.Elapsed,
                totalBytes > 0 && bytesDone > 0
                    ? TimeSpan.FromSeconds(sw.Elapsed.TotalSeconds * (totalBytes - bytesDone) / Math.Max(1, bytesDone))
                    : null,
                current));
        }

        FileStream? fs = null;
        KeyDerivation.DerivedKeys? keys = null;
        StreamMac? mac = null;
        var plainBuf = Array.Empty<byte>();

        try
        {
            Report();
            fs = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true);

            var salt = new byte[FormatConstants.SaltSize];
            RandomNumberGenerator.Fill(salt);
            var kdf = KdfParams.DefaultArgon2id;
            var passwordBytes = SensitiveBuffer.FromUtf8(request.Password);
            try
            {
                keys = KeyDerivation.CreateForEncryption(passwordBytes, salt, kdf);
            }
            finally
            {
                SensitiveBuffer.Zero(passwordBytes);
            }

            var manifest = new Manifest
            {
                HintObfuscated = string.IsNullOrWhiteSpace(request.Hint) ? null : HintCodec.Obfuscate(request.Hint!)
            };

            foreach (var item in items)
            {
                ct.ThrowIfCancellationRequested();
                manifest.Entries.Add(new ManifestEntry
                {
                    Type = item.IsDirectory ? EntryType.Directory : EntryType.File,
                    Path = item.RelativePath,
                    Size = item.IsDirectory ? 0 : sizeByPath[item.RelativePath]
                });
            }

            var headerBlob = HeaderCipher.EncryptManifest(manifest, keys.HeaderKey);
            var wrappedKey = KeyDerivation.WrapFileKey(keys.WrapKey, keys.FileKey, salt, FormatConstants.Version);

            // v2 固定头（含 KDF 参数，便于未来改参仍可解密）
            await WriteAsync(fs, FormatConstants.Magic, ct).ConfigureAwait(false);
            await WriteU16Async(fs, FormatConstants.Version, ct).ConfigureAwait(false);
            await WriteAsync(fs, salt, ct).ConfigureAwait(false);
            fs.WriteByte(kdf.Algorithm);
            await WriteU32Async(fs, (uint)kdf.MemoryKb, ct).ConfigureAwait(false);
            await WriteU32Async(fs, (uint)kdf.Iterations, ct).ConfigureAwait(false);
            fs.WriteByte((byte)kdf.Parallelism);
            await WriteAsync(fs, wrappedKey, ct).ConfigureAwait(false);
            await WriteU32Async(fs, (uint)headerBlob.Length, ct).ConfigureAwait(false);
            await WriteAsync(fs, headerBlob, ct).ConfigureAwait(false);
            await WriteU32Async(fs, (uint)hintBlob.Length, ct).ConfigureAwait(false);
            await WriteAsync(fs, hintBlob, ct).ConfigureAwait(false);

            mac = new StreamMac(keys.TagKey);
            mac.Append(wrappedKey);
            mac.Append(headerBlob);
            mac.Append(hintBlob);

            stage = OperationStage.Encrypting;
            ulong chunkIndex = 0;
            var cipherBuf = new byte[ChunkCipher.CipherSize(FormatConstants.ChunkPlainSize)];
            plainBuf = new byte[FormatConstants.ChunkPlainSize];

            foreach (var item in items)
            {
                ct.ThrowIfCancellationRequested();
                if (item.IsDirectory)
                {
                    continue;
                }

                Report(item.RelativePath);
                await using var input = await OpenReadWithRetryAsync(item.FullPath, ct).ConfigureAwait(false);
                long expected = sizeByPath.TryGetValue(item.RelativePath, out var sz) ? sz : new FileInfo(item.FullPath).Length;
                long actual = 0;
                while (true)
                {
                    ct.ThrowIfCancellationRequested();
                    int read = await input.ReadAsync(plainBuf.AsMemory(0, plainBuf.Length), ct).ConfigureAwait(false);
                    if (read <= 0)
                    {
                        break;
                    }

                    int written = ChunkCipher.EncryptChunk(keys.ChunkKey, chunkIndex, plainBuf.AsSpan(0, read), cipherBuf);
                    await WriteAsync(fs, cipherBuf.AsMemory(0, written), ct).ConfigureAwait(false);
                    mac.Append(cipherBuf.AsSpan(0, written));
                    chunkIndex++;
                    bytesDone += read;
                    actual += read;
                    Report(item.RelativePath);
                }

                if (actual != expected)
                {
                    throw new CryptoException(
                        CryptoErrorCode.SourceUnavailable,
                        $"文件在加密过程中被修改，已中止：{item.RelativePath}");
                }

                filesDone++;
                Report(item.RelativePath);
            }

            stage = OperationStage.Finalizing;
            Report();

            // Footer: total_chunks + stream_mac（MAC 覆盖 wrappedKey|header|hint|chunks）
            // KDF 参数不参与 MAC/AAD：篡改后会派生出不同的 wrapKey，解包 file key 时认证失败
            var footer = new byte[8 + FormatConstants.MacSize];
            BitConverter.TryWriteBytes(footer.AsSpan(0, 8), chunkIndex);
            var digest = mac.GetFinal();
            digest.CopyTo(footer, 8);
            await WriteAsync(fs, footer, ct).ConfigureAwait(false);

            await fs.FlushAsync(ct).ConfigureAwait(false);
            // 落盘后再改名，避免断电/蓝屏时留下“名字对了但内容残缺”的容器
            fs.Flush(flushToDisk: true);
            await fs.DisposeAsync().ConfigureAwait(false);
            fs = null;

            // 原子替换：File.Move(overwrite) 避免 delete+move 窗口
            File.Move(partPath, outputFull, overwrite: true);

            stage = OperationStage.Completed;
            Report();
            return new EncryptResult(
                outputFull,
                fileItems.Count,
                items.Count - fileItems.Count,
                totalBytes);
        }
        catch (OperationCanceledException)
        {
            TryDelete(fs, partPath);
            throw new CryptoException(CryptoErrorCode.Cancelled, "操作已取消。");
        }
        catch (CryptoException)
        {
            TryDelete(fs, partPath);
            throw;
        }
        catch (Exception ex)
        {
            TryDelete(fs, partPath);
            if (ex is IOException io && (io.HResult & 0xFFFF) is 32 or 33)
            {
                throw new CryptoException(
                    CryptoErrorCode.SourceUnavailable,
                    $"文件正被其他程序占用，无法读取：{ex.Message}",
                    ex);
            }
            throw new CryptoException(CryptoErrorCode.IoError, $"加密失败：{ex.Message}", ex);
        }
        finally
        {
            keys?.Zero();
            mac?.Dispose();
            SensitiveBuffer.Zero(plainBuf);
            if (fs is not null)
            {
                await fs.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// 规范化容器内相对路径，并拒绝会让容器无法解密的组合：
    /// 同一来源重复添加（静默合并）、多个来源映射到同一路径、文件与文件夹同名、父路径是文件。
    /// </summary>
    private static List<SourceItem> NormalizeItems(IReadOnlyList<SourceItem> items)
    {
        if (items.Count > SourceCollector.MaxEntryCount)
        {
            throw new CryptoException(
                CryptoErrorCode.InvalidArgument,
                $"项目数量超过上限（{SourceCollector.MaxEntryCount} 项），请分批加密。");
        }

        var result = new List<SourceItem>(items.Count);
        var indexByPath = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in items)
        {
            if (!PathGuard.TryNormalizeRelative(item.RelativePath, out var normalized))
            {
                throw new CryptoException(CryptoErrorCode.PathUnsafe, $"不安全的路径：{item.RelativePath}");
            }

            if (indexByPath.TryGetValue(normalized, out var existingIndex))
            {
                var existing = result[existingIndex];
                if (existing.IsDirectory == item.IsDirectory && SameSource(existing.FullPath, item.FullPath))
                {
                    continue; // 同一个文件/文件夹被加了两次，合并即可
                }

                var detail = existing.IsDirectory != item.IsDirectory
                    ? "同一路径既是文件又是文件夹"
                    : "多个来源对应同一个容器内路径";
                throw new CryptoException(
                    CryptoErrorCode.InvalidArgument,
                    $"{detail}：{normalized}（{DescribeSource(existing)} 与 {DescribeSource(item)}）。" +
                    "请先重命名，或改为添加它们所在的文件夹后再加密。");
            }

            indexByPath[normalized] = result.Count;
            // 直接选中的符号链接文件要解析到最终目标：FileInfo.Length 取的是链接自身长度，
            // 与实际读出的目标内容长度不一致，会被误判成“文件在加密过程中被修改”
            result.Add(item.IsDirectory ? item with { RelativePath = normalized } : ResolveLinkSource(item, normalized));
        }

        var filePaths = new HashSet<string>(
            result.Where(i => !i.IsDirectory).Select(i => i.RelativePath),
            StringComparer.OrdinalIgnoreCase);
        if (filePaths.Count == 0)
        {
            return result;
        }

        // 文件之下不能再有内容：否则解包时既无法创建同名目录，也无法写入文件
        foreach (var item in result)
        {
            for (var parent = ParentOf(item.RelativePath); parent.Length > 0; parent = ParentOf(parent))
            {
                if (filePaths.Contains(parent))
                {
                    throw new CryptoException(
                        CryptoErrorCode.InvalidArgument,
                        $"路径冲突：{item.RelativePath} 位于文件 {parent} 之下，无法同时加密。" +
                        "请先调整选择后再试。");
                }
            }
        }

        return result;
    }

    /// <summary>把符号链接文件解析到最终目标，避免长度校验用错尺寸。</summary>
    private static SourceItem ResolveLinkSource(SourceItem item, string normalized)
    {
        if (item.FullPath.Length == 0)
        {
            throw new CryptoException(CryptoErrorCode.InvalidArgument, $"缺少文件路径：{normalized}");
        }

        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(item.FullPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CryptoException(
                CryptoErrorCode.SourceUnavailable, $"无法访问文件：{item.FullPath}（{ex.Message}）", ex);
        }

        if ((attributes & FileAttributes.ReparsePoint) == 0)
        {
            return item with { RelativePath = normalized };
        }

        FileSystemInfo? target;
        try
        {
            target = File.ResolveLinkTarget(item.FullPath, returnFinalTarget: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CryptoException(
                CryptoErrorCode.SourceUnavailable, $"无法解析符号链接：{item.FullPath}（{ex.Message}）", ex);
        }

        if (target is null)
        {
            // 其它类型的重解析点（如云端占位文件）：按普通文件处理
            return item with { RelativePath = normalized };
        }

        if (target is DirectoryInfo)
        {
            throw new CryptoException(
                CryptoErrorCode.InvalidArgument, $"符号链接指向的是文件夹，请改为选择该文件夹：{item.FullPath}");
        }

        if (!File.Exists(target.FullName))
        {
            throw new CryptoException(
                CryptoErrorCode.SourceUnavailable, $"符号链接指向的文件不存在：{item.FullPath}");
        }

        return item with { RelativePath = normalized, FullPath = target.FullName };
    }

    /// <summary>
    /// 估算容器相对源数据的额外开销：每个数据块的 nonce+tag、固定头、footer，
    /// 以及清单与提示所需的头部余量。块大小由参数传入，
    /// 便于用小块在测试里模拟超大文件的块数量，而不必真的造出几十 GB 数据。
    /// </summary>
    internal static long EstimateContainerOverhead(long totalBytes, int chunkPlainSize, int entryCount)
    {
        if (chunkPlainSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkPlainSize), "分块大小必须为正数。");
        }

        long chunks = totalBytes <= 0 ? 0 : (totalBytes + chunkPlainSize - 1) / chunkPlainSize;
        long chunkOverhead;
        try
        {
            chunkOverhead = checked(chunks * (FormatConstants.NonceSize + FormatConstants.TagSize));
        }
        catch (OverflowException)
        {
            return long.MaxValue;
        }

        long headerReserve = FormatConstants.FixedHeaderSizeV2
                             + 8 + FormatConstants.MacSize
                             + 1024 + Math.Max(0, entryCount) * 128L;
        return chunkOverhead > long.MaxValue - headerReserve ? long.MaxValue : chunkOverhead + headerReserve;
    }

    /// <summary>
    /// 输出容器不能落在任何输入文件上：Windows 路径大小写不敏感，必须按同样规则比较，
    /// 否则最终 File.Move(overwrite) 会把源文件替换成密文。
    /// </summary>
    private static void EnsureOutputIsSeparate(string outputFull, IReadOnlyList<SourceItem> items)
    {
        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        foreach (var item in items)
        {
            if (item.FullPath.Length == 0)
            {
                continue;
            }

            string sourceFull;
            try
            {
                sourceFull = Path.GetFullPath(item.FullPath);
            }
            catch
            {
                continue;
            }

            if (!string.Equals(outputFull, sourceFull, comparison))
            {
                continue;
            }

            throw new CryptoException(
                CryptoErrorCode.InvalidArgument,
                $"输出路径与要加密的文件相同：{sourceFull}。请换一个保存位置或文件名后再试。");
        }
    }

    private static string ParentOf(string relativePath)
    {
        var index = relativePath.LastIndexOf('/');
        return index < 0 ? "" : relativePath[..index];
    }

    private static bool SameSource(string left, string right)
    {
        if (left.Length == 0 || right.Length == 0)
        {
            return left.Length == right.Length;
        }
        try
        {
            return string.Equals(Path.GetFullPath(left), Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static string DescribeSource(SourceItem item)
    {
        var kind = item.IsDirectory ? "文件夹" : "文件";
        return item.FullPath.Length == 0 ? kind : $"{kind} {item.FullPath}";
    }

    private static void TryDelete(FileStream? fs, string partPath)
    {
        try
        {
            fs?.Dispose();
            if (File.Exists(partPath))
            {
                File.Delete(partPath);
            }
        }
        catch
        {
            // 尽力清理，不掩盖原始错误
        }
    }

    internal static FileStream OpenReadLongPath(string path)
    {
        var full = Path.GetFullPath(path);
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && !full.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            full = @"\\?\" + full;
        }
        return new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
    }

    /// <summary>短暂自动重试被占用的文件；仍失败则抛 SourceUnavailable。</summary>
    internal static async Task<FileStream> OpenReadWithRetryAsync(string path, CancellationToken ct)
    {
        const int maxAttempts = 5;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                return OpenReadLongPath(path);
            }
            catch (IOException ex) when (attempt < maxAttempts && (ex.HResult & 0xFFFF) is 32 or 33)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(150 * attempt), ct).ConfigureAwait(false);
            }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) is 32 or 33)
            {
                throw new CryptoException(
                    CryptoErrorCode.SourceUnavailable,
                    $"文件正被其他程序占用，请关闭后重试：{Path.GetFileName(path)}",
                    ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw new CryptoException(
                    CryptoErrorCode.SourceUnavailable,
                    $"没有读取权限：{Path.GetFileName(path)}",
                    ex);
            }
        }
    }

    internal static FileStream OpenWriteLongPath(string path)
    {
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && !full.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            full = @"\\?\" + full;
        }
        return new FileStream(full, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true);
    }

    private static async Task WriteAsync(FileStream fs, byte[] data, CancellationToken ct) =>
        await fs.WriteAsync(data, ct).ConfigureAwait(false);

    private static async Task WriteAsync(FileStream fs, ReadOnlyMemory<byte> data, CancellationToken ct) =>
        await fs.WriteAsync(data, ct).ConfigureAwait(false);

    private static Task WriteAsync(Stream s, ReadOnlyMemory<byte> data, CancellationToken ct) =>
        s.WriteAsync(data, ct).AsTask();

    private static async Task WriteU16Async(FileStream fs, ushort value, CancellationToken ct)
    {
        var buf = BitConverter.GetBytes(value);
        await fs.WriteAsync(buf, ct).ConfigureAwait(false);
    }

    private static async Task WriteU32Async(FileStream fs, uint value, CancellationToken ct)
    {
        var buf = BitConverter.GetBytes(value);
        await fs.WriteAsync(buf, ct).ConfigureAwait(false);
    }
}
