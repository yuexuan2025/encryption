using System.Diagnostics;
using System.Security.Cryptography;
using YuexuanCrypto.Core.Crypto;
using YuexuanCrypto.Core.Format;
using YuexuanCrypto.Core.Security;

namespace YuexuanCrypto.Core.Pipeline;

/// <summary>解密管道：校验完整性、路径防护、冲突策略、失败清理。</summary>
public sealed class DecryptPipeline
{
    public async Task<DecryptResult> DecryptAsync(
        DecryptRequest request,
        IProgress<ProgressReport>? progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrEmpty(request.Password))
        {
            throw new CryptoException(CryptoErrorCode.InvalidArgument, "密码不能为空。");
        }
        if (string.IsNullOrEmpty(request.ContainerPath) || !File.Exists(request.ContainerPath))
        {
            throw new CryptoException(CryptoErrorCode.IoError, "找不到加密容器文件。");
        }

        var containerPath = Path.GetFullPath(request.ContainerPath);
        var outputRoot = Path.GetFullPath(request.OutputDirectory);

        var sw = Stopwatch.StartNew();
        long bytesDone = 0;
        long bytesTotal = 0;
        int filesDone = 0;
        int filesTotal = 0;
        int skipped = 0;
        int renamed = 0;
        int delivered = 0;
        var stage = OperationStage.Preparing;
        var warnings = new List<string>();

        void Report(string? current = null)
        {
            progress?.Report(new ProgressReport(
                bytesDone,
                bytesTotal,
                filesDone,
                filesTotal,
                stage,
                sw.Elapsed.TotalSeconds <= 0 ? 0 : bytesDone / sw.Elapsed.TotalSeconds,
                sw.Elapsed,
                bytesTotal > 0 && bytesDone > 0
                    ? TimeSpan.FromSeconds(sw.Elapsed.TotalSeconds * (bytesTotal - bytesDone) / Math.Max(1, bytesDone))
                    : null,
                current));
        }

        KeyDerivation.DerivedKeys? keys = null;
        StreamMac? mac = null;
        var tempOutputs = new List<string>();
        var pendingCommits = new List<(string Part, string Dest, string EntryPath)>();
        var createdDirs = new List<string>();
        // 可复用的块缓冲：大文件解密时避免每 1 MiB 反复分配（明文缓冲用后清零）
        var plainBuf = Array.Empty<byte>();
        var chunkBuf = Array.Empty<byte>();

        // 本次操作内已占用的路径，用于识别容器内重名、文件与文件夹同名、父子路径冲突
        var acceptedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var acceptedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dirsNeeded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var tempToken = Guid.NewGuid().ToString("N")[..8];
        var partSerial = 0;

        try
        {
            Report();
            await using var fs = EncryptPipeline.OpenReadLongPath(containerPath);

            // 固定头
            var magic = await ReadExactAsync(fs, FormatConstants.MagicLength, ct).ConfigureAwait(false);
            if (magic is null || !magic.AsSpan().SequenceEqual(FormatConstants.Magic))
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, "文件不是有效的 .yuexuan 加密容器。");
            }

            var verBytes = await ReadExactAsync(fs, 2, ct).ConfigureAwait(false);
            if (verBytes is null)
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
            }
            ushort version = BitConverter.ToUInt16(verBytes);
            if (version is not (FormatConstants.Version or FormatConstants.VersionV1))
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, $"不支持的容器版本：{version}。");
            }

            var salt = await ReadExactAsync(fs, FormatConstants.SaltSize, ct).ConfigureAwait(false)
                ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");

            KdfParams kdf;
            if (version == FormatConstants.VersionV1)
            {
                kdf = KdfParams.LegacyPbkdf2;
            }
            else
            {
                var algo = await ReadExactAsync(fs, 1, ct).ConfigureAwait(false)
                    ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
                var mem = await ReadExactAsync(fs, 4, ct).ConfigureAwait(false)
                    ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
                var iters = await ReadExactAsync(fs, 4, ct).ConfigureAwait(false)
                    ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
                var par = await ReadExactAsync(fs, 1, ct).ConfigureAwait(false)
                    ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
                kdf = new KdfParams(
                    algo[0],
                    (int)BitConverter.ToUInt32(mem),
                    (int)BitConverter.ToUInt32(iters),
                    par[0]);
            }

            // 头部字段不受密码保护，必须先卡范围：否则一个几 KB 的恶意容器就能让本机
            // 在验证密码之前分配数 GB 内存或长时间运算
            if (!kdf.IsWithinSupportedLimits())
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, "容器的密钥派生参数异常，已拒绝解密。");
            }

            var wrappedKey = await ReadExactAsync(fs, FormatConstants.NonceSize + FormatConstants.KeySize + FormatConstants.TagSize, ct).ConfigureAwait(false)
                ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");

            // v1 有未使用的 headerNonce，需跳过以保持兼容
            if (version == FormatConstants.VersionV1)
            {
                _ = await ReadExactAsync(fs, FormatConstants.NonceSize, ct).ConfigureAwait(false)
                    ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
            }

            var headerLenBytes = await ReadExactAsync(fs, 4, ct).ConfigureAwait(false)
                ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
            uint headerLen = BitConverter.ToUInt32(headerLenBytes);
            if (headerLen > FormatConstants.MaxHeaderBytes)
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, "容器头过大，文件可能已损坏。");
            }
            var headerBlob = await ReadExactAsync(fs, (int)headerLen, ct).ConfigureAwait(false)
                ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");

            var hintLenBytes = await ReadExactAsync(fs, 4, ct).ConfigureAwait(false)
                ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");
            uint hintLen = BitConverter.ToUInt32(hintLenBytes);
            if (hintLen > HintStore.MaxEncodedBytes)
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, "容器头异常。");
            }
            var hintBlob = await ReadExactAsync(fs, (int)hintLen, ct).ConfigureAwait(false)
                ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器头不完整。");

            // 双因子：密码 + 软件因子
            var passwordBytes = SensitiveBuffer.FromUtf8(request.Password);
            byte[] wrapKey;
            try
            {
                wrapKey = KeyDerivation.DeriveWrapKey(passwordBytes, salt, kdf);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
            {
                // 头部参数不受密码保护：非法组合属于容器损坏，不能报成 IO 失败
                throw new CryptoException(
                    CryptoErrorCode.Corrupted, "容器的密钥派生参数异常，已拒绝解密。", ex);
            }
            finally
            {
                SensitiveBuffer.Zero(passwordBytes);
            }

            if (!KeyDerivation.TryUnwrapFileKey(wrapKey, wrappedKey, salt, version, out var fileKey))
            {
                SensitiveBuffer.Zero(wrapKey);
                throw new CryptoException(CryptoErrorCode.WrongPassword, "密码错误，或此文件需要使用配套软件解密。");
            }

            keys = KeyDerivation.Expand(wrapKey, fileKey, salt);

            // headerBlob 自身布局为 nonce||ct||tag（见 HeaderCipher）
            Manifest? manifest;
            try
            {
                manifest = HeaderCipher.TryDecryptManifest(headerBlob, keys.HeaderKey);
            }
            catch
            {
                manifest = null;
            }
            if (manifest is null)
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, "容器头已损坏。");
            }
            if (manifest.Entries is null)
            {
                // 清单缺字段时反序列化会给出 null，必须在遍历前拦下，不能让它变成空引用异常
                throw new CryptoException(CryptoErrorCode.Corrupted, "容器头缺少文件清单。");
            }

            filesTotal = 0;
            bytesTotal = 0;
            foreach (var entry in manifest.Entries)
            {
                if (entry is null)
                {
                    throw new CryptoException(CryptoErrorCode.Corrupted, "容器头中的文件清单包含空条目。");
                }
                if (entry.Type != EntryType.File)
                {
                    continue;
                }
                if (entry.Size < 0 || bytesTotal > long.MaxValue - entry.Size)
                {
                    throw new CryptoException(CryptoErrorCode.Corrupted, "容器头中的文件大小异常。");
                }
                filesTotal++;
                bytesTotal += entry.Size;
            }

            // 密码、KDF 参数与清单全部校验通过后才创建输出目录：
            // 密码错误的尝试不会在磁盘上留下空目录
            try
            {
                Directory.CreateDirectory(outputRoot);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                throw new CryptoException(CryptoErrorCode.IoError, $"无法创建输出目录：{outputRoot}（{ex.Message}）", ex);
            }

            // 解密前预检磁盘空间：两阶段提交在提交前会同时占用全部明文，
            // 空间不足时应在开始前就报错，而不是跑到最后再回滚
            try
            {
                var drive = new DriveInfo(Path.GetPathRoot(outputRoot) ?? "C:\\");
                long need = bytesTotal + (16L << 20);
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
                // 无法检测时继续，写入失败会按单个文件跳过
            }

            mac = new StreamMac(keys.TagKey);
            mac.Append(wrappedKey);
            mac.Append(headerBlob);
            mac.Append(hintBlob);

            stage = OperationStage.Decrypting;
            ulong chunkIndex = 0;
            plainBuf = new byte[FormatConstants.ChunkPlainSize];
            chunkBuf = new byte[ChunkCipher.CipherSize(FormatConstants.ChunkPlainSize)];
            EncryptPipeline.CleanupPartFiles(outputRoot, tempToken);

            foreach (var entry in manifest.Entries)
            {
                ct.ThrowIfCancellationRequested();

                // 路径逃逸代表容器内容可疑，整包中止
                if (!PathGuard.TryMapUnderRoot(outputRoot, entry.Path, out var targetPath))
                {
                    throw new CryptoException(CryptoErrorCode.PathUnsafe, $"容器包含不安全路径：{entry.Path}");
                }

                if (entry.Type == EntryType.Directory)
                {
                    if (acceptedFiles.Contains(targetPath) || HasFileAncestor(targetPath, acceptedFiles))
                    {
                        warnings.Add($"路径冲突，已跳过文件夹：{entry.Path}");
                        continue;
                    }

                    acceptedDirs.Add(targetPath);
                    if (Directory.Exists(targetPath))
                    {
                        continue;
                    }

                    try
                    {
                        Directory.CreateDirectory(targetPath);
                        createdDirs.Add(targetPath);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
                    {
                        warnings.Add($"无法创建文件夹，已跳过：{entry.Path}（{ex.Message}）");
                    }
                    continue;
                }

                if (entry.Type != EntryType.File)
                {
                    continue;
                }

                if (entry.Size < 0)
                {
                    filesDone++;
                    skipped++;
                    warnings.Add($"文件大小非法，已跳过：{entry.Path}");
                    continue;
                }

                // 冲突逐个文件判定，不让单个冲突毁掉整包
                var (conflictReason, canOverwrite) = DetectFileConflict(
                    targetPath, acceptedFiles, acceptedDirs, dirsNeeded);
                if (conflictReason is not null)
                {
                    var effective = request.ConflictPolicy;
                    if (effective == ConflictPolicy.Ask && request.ConflictResolver is not null)
                    {
                        effective = request.ConflictResolver(entry.Path, targetPath);
                    }

                    if (effective == ConflictPolicy.Overwrite && canOverwrite)
                    {
                        // 允许覆盖同名文件：继续按原路径写出，提交阶段做备份替换
                    }
                    else if (effective == ConflictPolicy.Rename)
                    {
                        targetPath = MakeUniquePath(targetPath, acceptedFiles, acceptedDirs, dirsNeeded);
                        renamed++;
                    }
                    else
                    {
                        // 跳过也要把该文件的块读出并校验，保证后续块索引与 MAC 不错位
                        chunkIndex = await SkipFileChunksAsync(
                            fs, keys.ChunkKey, entry.Size, chunkIndex, mac!, chunkBuf, plainBuf, ct).ConfigureAwait(false);
                        bytesDone += entry.Size;
                        filesDone++;
                        skipped++;
                        warnings.Add($"{conflictReason}，已跳过：{entry.Path}");
                        Report(entry.Path);
                        continue;
                    }
                }

                Report(entry.Path);
                // 临时名带专用前缀 + 本次操作标识 + 序号：避免容器内重名互相覆盖，
                // 也让清理逻辑只认自己的文件（用户自己的 *.part 不会被误删）
                var partPath = Path.Combine(
                    Path.GetDirectoryName(targetPath) ?? outputRoot,
                    FormatConstants.PartPrefix + tempToken + "-" + (++partSerial) + FormatConstants.PartExtension);
                tempOutputs.Add(partPath);
                long remaining = entry.Size;
                try
                {
                    await using (var output = EncryptPipeline.OpenWriteLongPath(partPath))
                    {
                        while (remaining > 0)
                        {
                            ct.ThrowIfCancellationRequested();
                            int plainLen = (int)Math.Min(FormatConstants.ChunkPlainSize, remaining);
                            int cipherLen = ChunkCipher.CipherSize(plainLen);
                            var block = chunkBuf.AsMemory(0, cipherLen);
                            if (await ReadIntoAsync(fs, block, ct).ConfigureAwait(false) != cipherLen)
                            {
                                throw new CryptoException(CryptoErrorCode.Corrupted, $"数据块不完整：{entry.Path}");
                            }
                            mac.Append(block.Span);

                            if (!ChunkCipher.TryDecryptChunk(keys.ChunkKey, chunkIndex, block.Span, plainLen, plainBuf))
                            {
                                throw new CryptoException(CryptoErrorCode.IntegrityFailed, "数据校验失败：文件已损坏或被篡改。");
                            }

                            chunkIndex++;
                            remaining -= plainLen;
                            bytesDone += plainLen;
                            await output.WriteAsync(plainBuf.AsMemory(0, plainLen), ct).ConfigureAwait(false);
                            Report(entry.Path);
                        }

                        await output.FlushAsync(ct).ConfigureAwait(false);
                        // 落盘后再进入提交阶段，避免断电时文件只存在于系统缓存
                        output.Flush(flushToDisk: true);
                    }
                }
                catch (Exception ex) when (ex is not CryptoException && ex is not OperationCanceledException)
                {
                    // 单个文件写不出去（权限、非法文件名、磁盘满等）只影响它自己
                    TryDelete(partPath);
                    if (remaining > 0)
                    {
                        chunkIndex = await SkipFileChunksAsync(
                            fs, keys.ChunkKey, remaining, chunkIndex, mac!, chunkBuf, plainBuf, ct).ConfigureAwait(false);
                        bytesDone += remaining;
                    }
                    filesDone++;
                    skipped++;
                    warnings.Add($"无法写入，已跳过：{entry.Path}（{ex.Message}）");
                    continue;
                }

                acceptedFiles.Add(targetPath);
                MarkParentDirs(targetPath, dirsNeeded);
                pendingCommits.Add((partPath, targetPath, entry.Path));
                filesDone++;
            }

            // Footer 校验
            stage = OperationStage.Finalizing;
            Report();
            var footer = await ReadExactAsync(fs, 8 + FormatConstants.MacSize, ct).ConfigureAwait(false)
                ?? throw new CryptoException(CryptoErrorCode.Corrupted, "容器尾不完整。");
            ulong totalChunks = BitConverter.ToUInt64(footer, 0);
            var expectedMac = footer.AsSpan(8, FormatConstants.MacSize).ToArray();
            var actualMac = mac.GetFinal();
            if (totalChunks != chunkIndex || !CryptographicOperations.FixedTimeEquals(expectedMac, actualMac))
            {
                foreach (var p in tempOutputs)
                {
                    TryDelete(p);
                }
                throw new CryptoException(CryptoErrorCode.IntegrityFailed, "容器完整性校验失败：文件已损坏或被篡改。");
            }

            // 多余数据视为损坏
            var extra = await fs.ReadAsync(new byte[1], ct).ConfigureAwait(false);
            if (extra > 0)
            {
                foreach (var p in tempOutputs)
                {
                    TryDelete(p);
                }
                throw new CryptoException(CryptoErrorCode.Corrupted, "容器尾部存在多余数据。");
            }

            // 校验全部通过后才提交；逐个文件提交，单个失败不影响其它文件
            foreach (var (part, dest, entryPath) in pendingCommits)
            {
                try
                {
                    if (Directory.Exists(dest))
                    {
                        TryDelete(part);
                        skipped++;
                        warnings.Add($"目标位置已存在同名文件夹，未写入：{entryPath}");
                        continue;
                    }

                    var backup = dest + "." + tempToken + ".yx-bak";
                    var result = TryCommitFile(part, dest, backup, entryPath);
                    if (result.Delivered)
                    {
                        delivered++;
                        if (result.Notice is not null)
                        {
                            warnings.Add(result.Notice);
                        }
                        continue;
                    }

                    TryDelete(part);
                    skipped++;
                    warnings.Add(result.Warning!);
                }
                catch (Exception ex)
                {
                    Trace.WriteLine($"[commit] 提交文件异常：{entryPath}；{ex}");
                    TryDelete(part);
                    skipped++;
                    warnings.Add(CommitSkipWarning(entryPath));
                }
            }

            stage = OperationStage.Completed;
            Report();
            EncryptPipeline.CleanupPartFiles(outputRoot, tempToken);
            return new DecryptResult(
                delivered,
                manifest.Entries.Count(e => e.Type == EntryType.Directory),
                skipped,
                renamed,
                bytesDone)
            {
                Warnings = warnings
            };
        }
        catch (OperationCanceledException)
        {
            CleanupOutputs(tempOutputs, createdDirs);
            throw new CryptoException(CryptoErrorCode.Cancelled, "操作已取消。");
        }
        catch (CryptoException)
        {
            CleanupOutputs(tempOutputs, createdDirs);
            throw;
        }
        catch (Exception ex)
        {
            CleanupOutputs(tempOutputs, createdDirs);
            throw new CryptoException(CryptoErrorCode.IoError, $"解密失败：{ex.Message}", ex);
        }
        finally
        {
            keys?.Zero();
            mac?.Dispose();
            SensitiveBuffer.Zero(plainBuf);
        }
    }

    private static void CleanupOutputs(List<string> parts, List<string> dirs)
    {
        foreach (var p in parts)
        {
            TryDelete(p);
        }
        // 仅删除本次新建的空目录
        foreach (var d in dirs.OrderByDescending(d => d.Length))
        {
            try
            {
                if (Directory.Exists(d) && !Directory.EnumerateFileSystemEntries(d).Any())
                {
                    Directory.Delete(d);
                }
            }
            catch
            {
                // 忽略清理失败
            }
        }
    }

    /// <summary>读取容器中的提示词（无需密码，软件因子混淆）。兼容 v1/v2 头布局。</summary>
    public static string? ReadHint(string containerPath)
    {
        try
        {
            using var fs = EncryptPipeline.OpenReadLongPath(containerPath);
            var magic = new byte[FormatConstants.MagicLength];
            if (fs.Read(magic, 0, magic.Length) != magic.Length || !magic.AsSpan().SequenceEqual(FormatConstants.Magic))
            {
                return null;
            }

            var verBytes = new byte[2];
            if (fs.Read(verBytes, 0, 2) != 2)
            {
                return null;
            }
            ushort version = BitConverter.ToUInt16(verBytes);

            // 跳过 salt
            fs.Position += FormatConstants.SaltSize;

            if (version == FormatConstants.VersionV1)
            {
                // v1: wrappedKey(60) + headerNonce(12) + headerLen(4)
                fs.Position += FormatConstants.NonceSize + FormatConstants.KeySize + FormatConstants.TagSize
                               + FormatConstants.NonceSize;
            }
            else
            {
                // v2: kdf(1+4+4+1) + wrappedKey(60) + headerLen(4)
                fs.Position += 1 + 4 + 4 + 1
                               + FormatConstants.NonceSize + FormatConstants.KeySize + FormatConstants.TagSize;
            }

            var lenBuf = new byte[4];
            if (fs.Read(lenBuf, 0, 4) != 4)
            {
                return null;
            }
            uint headerLen = BitConverter.ToUInt32(lenBuf);
            if (headerLen > FormatConstants.MaxHeaderBytes)
            {
                return null;
            }
            fs.Position += headerLen;

            var hintLenBuf = new byte[4];
            if (fs.Read(hintLenBuf, 0, 4) != 4)
            {
                return null;
            }
            uint hintLen = BitConverter.ToUInt32(hintLenBuf);
            if (hintLen > HintStore.MaxEncodedBytes)
            {
                return null;
            }
            var hintBlob = new byte[hintLen];
            if (hintLen > 0 && fs.Read(hintBlob, 0, (int)hintLen) != (int)hintLen)
            {
                return null;
            }
            return HintStore.Decode(hintBlob);
        }
        catch
        {
            return null;
        }
    }

    private static async Task<ulong> SkipFileChunksAsync(
        Stream fs,
        byte[] chunkKey,
        long size,
        ulong chunkIndex,
        StreamMac mac,
        byte[] chunkBuf,
        byte[] plainBuf,
        CancellationToken ct)
    {
        long remaining = size;
        while (remaining > 0)
        {
            ct.ThrowIfCancellationRequested();
            int plainLen = (int)Math.Min(FormatConstants.ChunkPlainSize, remaining);
            int cipherLen = ChunkCipher.CipherSize(plainLen);
            var block = chunkBuf.AsMemory(0, cipherLen);
            if (await ReadIntoAsync(fs, block, ct).ConfigureAwait(false) != cipherLen)
            {
                throw new CryptoException(CryptoErrorCode.Corrupted, "数据块不完整。");
            }
            mac.Append(block.Span);
            if (!ChunkCipher.TryDecryptChunk(chunkKey, chunkIndex, block.Span, plainLen, plainBuf))
            {
                throw new CryptoException(CryptoErrorCode.IntegrityFailed, "数据校验失败：文件已损坏或被篡改。");
            }
            chunkIndex++;
            remaining -= plainLen;
        }
        return chunkIndex;
    }

    /// <summary>判定文件目标路径是否冲突；返回原因与是否允许覆盖同名文件。</summary>
    private static (string? Reason, bool CanOverwrite) DetectFileConflict(
        string destPath,
        HashSet<string> acceptedFiles,
        HashSet<string> acceptedDirs,
        HashSet<string> dirsNeeded)
    {
        if (acceptedFiles.Contains(destPath))
        {
            return ("容器内存在重名文件", true);
        }
        if (acceptedDirs.Contains(destPath) || dirsNeeded.Contains(destPath))
        {
            return ("与本次解密创建的文件夹同名", false);
        }
        if (HasFileAncestor(destPath, acceptedFiles))
        {
            return ("父路径是文件", false);
        }
        if (File.Exists(destPath))
        {
            return ("目标已存在同名文件", true);
        }
        if (Directory.Exists(destPath))
        {
            return ("目标位置已存在同名文件夹", false);
        }
        return (null, false);
    }

    private static bool HasFileAncestor(string path, HashSet<string> acceptedFiles)
    {
        var parent = Path.GetDirectoryName(path);
        while (!string.IsNullOrEmpty(parent))
        {
            if (acceptedFiles.Contains(parent))
            {
                return true;
            }
            var next = Path.GetDirectoryName(parent);
            if (string.IsNullOrEmpty(next) || next == parent)
            {
                break;
            }
            parent = next;
        }
        return false;
    }

    /// <summary>登记某个文件的所有父目录，后续同名条目不能把它们变成文件。</summary>
    private static void MarkParentDirs(string path, HashSet<string> dirsNeeded)
    {
        var parent = Path.GetDirectoryName(path);
        while (!string.IsNullOrEmpty(parent))
        {
            dirsNeeded.Add(parent);
            var next = Path.GetDirectoryName(parent);
            if (string.IsNullOrEmpty(next) || next == parent)
            {
                break;
            }
            parent = next;
        }
    }

    /// <summary>单文件提交结果：Warning 为需要用户注意的跳过原因，Notice 为成功后的清理提示。</summary>
    internal sealed record CommitResult(string? Warning = null, string? Notice = null)
    {
        public bool Delivered => Warning is null;
    }

    /// <summary>
    /// 把临时文件提交到最终路径。成功时返回 <see cref="CommitResult.Delivered"/> 为 true；
    /// 失败时尽量把原文件放回可见位置，告警文案只用中文，技术细节写调试输出。
    /// </summary>
    internal static CommitResult TryCommitFile(string part, string dest, string backup, string entryPath)
    {
        if (!File.Exists(dest))
        {
            File.Move(part, dest, overwrite: true);
            return new CommitResult();
        }

        TryDelete(backup);
        try
        {
            // 原子替换：目标与备份在同一次调用里完成交换，
            // 不会出现「dest 已消失、只剩备份名」的断电窗口
            File.Replace(part, dest, backup, ignoreMetadataErrors: true);
            return new CommitResult(Notice: DeleteBackup(backup));
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or IOException or UnauthorizedAccessException)
        {
            // 文件系统不支持原子替换（部分网络盘/FAT）时回退到两次改名
            Trace.WriteLine($"[commit] 原子替换失败，回退两次改名：{entryPath}；{ex}");
        }

        try
        {
            File.Move(dest, backup);
        }
        catch (Exception ex)
        {
            // 还没动到原文件：它仍在原位，直接跳过
            Trace.WriteLine($"[commit] 备份原文件失败：{entryPath}；{ex}");
            return new CommitResult(Warning: CommitSkipWarning(entryPath));
        }

        try
        {
            File.Move(part, dest, overwrite: true);
            return new CommitResult(Notice: DeleteBackup(backup));
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"[commit] 写入目标失败：{entryPath}；临时文件={part}；{ex}");
            // 回滚：把原文放回可见位置，不能让它以 .yx-bak 的名字消失
            if (TryRestoreOriginal(backup, dest))
            {
                return new CommitResult(Warning: CommitSkipWarning(entryPath));
            }
            return new CommitResult(Warning: OriginalNotRestoredWarning(entryPath, backup));
        }
    }

    /// <summary>删除过渡备份；删不掉时给出可操作的提示，而不是静默吞掉。</summary>
    private static string? DeleteBackup(string backup)
    {
        TryDelete(backup);
        if (!File.Exists(backup))
        {
            return null;
        }
        Trace.WriteLine($"[commit] 过渡备份未能删除：{backup}");
        return BackupCleanupNotice(backup);
    }

    /// <summary>把备份文件放回目标位置；返回是否成功（失败时调用方必须明确告知用户备份名）。</summary>
    internal static bool TryRestoreOriginal(string backup, string dest)
    {
        if (!File.Exists(backup))
        {
            return false;
        }

        try
        {
            if (File.Exists(dest))
            {
                // 目标可能已被写成半截文件，用一次原子替换把原文换回来
                File.Replace(backup, dest, null, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(backup, dest);
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>跳过单个文件的提示：不暴露临时文件名、异常原文等内部细节。</summary>
    internal static string CommitSkipWarning(string entryPath) =>
        $"写入目标失败，原文件未被改动，已跳过：{entryPath}";

    /// <summary>连回滚都失败时的提示：明确告诉用户原文件现在叫什么名字。</summary>
    internal static string OriginalNotRestoredWarning(string entryPath, string backup) =>
        $"写入失败：{entryPath} 的原文件暂时改名保存为 {Path.GetFileName(backup)}，请把它改回原名后再试。";

    /// <summary>过渡备份删不掉时的提示。</summary>
    internal static string BackupCleanupNotice(string backup) =>
        $"临时备份未能自动删除：{Path.GetFileName(backup)}，可手动删除。";

    private static string MakeUniquePath(
        string path,
        HashSet<string> acceptedFiles,
        HashSet<string> acceptedDirs,
        HashSet<string> dirsNeeded)
    {
        var dir = Path.GetDirectoryName(path) ?? "";
        var name = Path.GetFileNameWithoutExtension(path);
        var ext = Path.GetExtension(path);
        for (int i = 1; i < 100_000; i++)
        {
            var candidate = Path.Combine(dir, $"{name} ({i}){ext}");
            if (File.Exists(candidate)
                || Directory.Exists(candidate)
                || acceptedFiles.Contains(candidate)
                || acceptedDirs.Contains(candidate)
                || dirsNeeded.Contains(candidate))
            {
                continue;
            }
            return candidate;
        }
        throw new CryptoException(CryptoErrorCode.IoError, "目标目录中无法生成不冲突的文件名。");
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // 忽略清理失败
        }
    }

    private static async Task<byte[]?> ReadExactAsync(Stream stream, int count, CancellationToken ct)
    {
        var buf = new byte[count];
        return await ReadIntoAsync(stream, buf, ct).ConfigureAwait(false) == count ? buf : null;
    }

    /// <summary>把数据读满指定缓冲；返回实际读到的字节数（不足即遇到文件尾）。</summary>
    private static async Task<int> ReadIntoAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer[offset..], ct).ConfigureAwait(false);
            if (n <= 0)
            {
                break;
            }
            offset += n;
        }
        return offset;
    }
}
