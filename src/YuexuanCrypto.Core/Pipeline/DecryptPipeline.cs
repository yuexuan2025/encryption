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
            CleanupPartFiles(outputRoot, tempToken);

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
                // 临时名带本次操作标识与序号，避免容器内重名时互相覆盖、也避免与其它实例同名冲突
                var partPath = targetPath + "." + tempToken + "-" + (++partSerial) + FormatConstants.PartExtension;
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

                    string? backup = null;
                    if (File.Exists(dest))
                    {
                        backup = dest + "." + tempToken + ".yx-bak";
                        TryDelete(backup);
                        try
                        {
                            // 原子替换：目标与备份在同一次调用里完成交换，
                            // 不会出现「dest 已消失、只剩备份名」的断电窗口
                            File.Replace(part, dest, backup, ignoreMetadataErrors: true);
                        }
                        catch (Exception ex) when (ex is PlatformNotSupportedException
                                                       or IOException or UnauthorizedAccessException)
                        {
                            // 文件系统不支持原子替换（部分网络盘/FAT）时回退到两次改名
                            File.Move(dest, backup);
                            try
                            {
                                File.Move(part, dest, overwrite: true);
                            }
                            catch
                            {
                                // 只回滚这一个文件：把备份放回原位
                                if (File.Exists(backup) && !File.Exists(dest))
                                {
                                    File.Move(backup, dest);
                                }
                                throw;
                            }
                        }

                        TryDelete(backup);
                    }
                    else
                    {
                        File.Move(part, dest, overwrite: true);
                    }

                    delivered++;
                }
                catch (Exception ex)
                {
                    TryDelete(part);
                    skipped++;
                    warnings.Add($"写入目标失败，已跳过：{entryPath}（{ex.Message}）");
                }
            }

            stage = OperationStage.Completed;
            Report();
            CleanupPartFiles(outputRoot, tempToken);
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

    /// <summary>临时文件的过期时限：超过这个时间且能独占打开的 .part 视为上次被强杀的残留。</summary>
    private static readonly TimeSpan StalePartAge = TimeSpan.FromHours(24);

    /// <summary>
    /// 清理输出目录里的临时文件，避免被强杀/断电后残留的 .part 永久堆积。
    /// 只处理本程序命名的临时文件（<c>名字.8位十六进制-序号.part</c>），
    /// 用户自己的 movie.mp4.part 之类文件一律不动：
    /// 1) 文件名带本次操作 token 的属于本操作，直接删除；
    /// 2) 其它本程序临时文件只在超过 <see cref="StalePartAge"/> 且能独占打开（说明没有实例在写）时删除。
    /// 清理失败一律忽略，不影响解密结果。
    /// </summary>
    private static void CleanupPartFiles(string root, string token)
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(root, "*.part", SearchOption.AllDirectories))
            {
                try
                {
                    var name = Path.GetFileName(file);
                    if (!IsOwnPartName(name))
                    {
                        continue; // 不是本程序生成的临时文件
                    }

                    if (!name.Contains(token, StringComparison.OrdinalIgnoreCase))
                    {
                        if (DateTime.UtcNow - File.GetLastWriteTimeUtc(file) < StalePartAge)
                        {
                            continue; // 可能是其它实例正在写的文件
                        }
                        using var probe = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    }
                    File.Delete(file);
                }
                catch
                {
                    // 被占用或无权限：留给下次运行
                }
            }
        }
        catch
        {
            // 目录不可枚举时放弃清理
        }
    }

    /// <summary>
    /// 判断文件名是否符合本模块的临时文件命名：<c>名字.8位十六进制-序号.part</c>。
    /// 用来把清理范围限制在自己写出的文件上，避免误删用户自己的 *.part 文件。
    /// </summary>
    private static bool IsOwnPartName(string fileName)
    {
        if (!fileName.EndsWith(FormatConstants.PartExtension, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var stem = fileName[..^FormatConstants.PartExtension.Length];
        var dot = stem.LastIndexOf('.');
        if (dot < 0 || dot == stem.Length - 1)
        {
            return false;
        }

        var suffix = stem[(dot + 1)..];
        var dash = suffix.IndexOf('-');
        if (dash != 8)
        {
            return false;
        }

        for (var i = 0; i < 8; i++)
        {
            if (!char.IsAsciiHexDigit(suffix[i]))
            {
                return false;
            }
        }

        var serial = suffix[(dash + 1)..];
        if (serial.Length == 0)
        {
            return false;
        }
        foreach (var c in serial)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        return true;
    }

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
