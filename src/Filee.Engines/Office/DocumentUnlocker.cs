// Unlocks password-protected PDFs and Office documents (docx, xlsx, pptx saved with a password to open) for the
// job queue: the password is verified and a decrypted copy is written into the job's work directory, which the
// route converts. The original is left as it is, and the password is never kept anywhere.
//
// PDFs are read with PdfPig (which says whether a password is needed) and decrypted with PDFsharp: the pages are
// imported into a new document, which saves without encryption. An encrypted OOXML document (Word's "Encrypt with
// Password") is not a ZIP any more but an OLE compound file holding EncryptionInfo and EncryptedPackage; the agile
// encryption (MS-OFFCRYPTO, Office 2007 and later, SHA-512 + AES) is decrypted here directly. Older kinds of
// encryption (the RC4 of legacy .doc files) are not decrypted: the file fails with a message, like before.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Filee.Core.Conversion;
using Filee.Engines.Pdf;
using PdfSharp.Pdf;
using PdfSharp.Pdf.IO;
using UglyToad.PdfPig.Exceptions;

namespace Filee.Engines.Office;

public sealed class DocumentUnlocker : IDocumentUnlocker
{
    private static readonly byte[] OleMagic = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

    public bool CanUnlock(string path, string format) => format switch
    {
        // A PDF is checked for real in UnlockAsync: an owner password that only guards changes needs none to read it.
        "pdf" => true,
        // An OOXML document saved with a password is an OLE compound file; an unprotected one is a ZIP.
        "docx" or "xlsx" or "pptx" => HasMagic(path, OleMagic),
        _ => false,
    };

    public async Task<string> UnlockAsync(string path, string format, string? password, string workDirectory, CancellationToken cancellationToken)
    {
        if (format == "pdf")
            return await UnlockPdfAsync(path, password, workDirectory, cancellationToken);
        return await Task.Run(() => UnlockOoxml(path, password, workDirectory), cancellationToken);
    }

    // ───────────────────────── PDF ─────────────────────────

    private static async Task<string> UnlockPdfAsync(string path, string? password, string workDirectory, CancellationToken cancellationToken)
    {
        var bytes = await File.ReadAllBytesAsync(path, cancellationToken);
        try
        {
            using var pdf = UglyToad.PdfPig.PdfDocument.Open(bytes,
                new UglyToad.PdfPig.ParsingOptions { UseLenientParsing = true, Password = password ?? "" });
        }
        catch (PdfDocumentEncryptedException)
        {
            throw password is null
                ? Locked(path)
                : new DocumentPasswordException(Wrong(path), wrongPassword: true);
        }
        if (password is null)
            return path; // opens as it is (no password to open, maybe only one against changes): nothing to unlock

        var copy = Path.Combine(workDirectory, Path.GetFileName(path));
        try
        {
            using (var source = PdfReader.Open(path, password, PdfDocumentOpenMode.Import))
            using (var decrypted = new PdfDocument())
            {
                for (var i = 0; i < source.PageCount; i++)
                    decrypted.AddPage(source.Pages[i]);
                // SaveDated writes the file's dates in the Gregorian calendar, as every other PDF save here does.
                PdfSharpConverter.SaveDated(decrypted, copy);
            }
            return copy;
        }
        catch (Exception ex) when (ex.Message.Contains("password", StringComparison.OrdinalIgnoreCase))
        {
            // PDFsharp judged before PdfPig could (a damaged or rare file): a wrong password says so like the usual path.
            throw new DocumentPasswordException(Wrong(path), wrongPassword: true);
        }
    }

    private static DocumentPasswordException Locked(string path) =>
        new($"{Path.GetFileName(path)} is password-protected. Filee needs its password to convert it.", wrongPassword: false);

    private static string Wrong(string path) =>
        $"{Path.GetFileName(path)} is password-protected, and the password is wrong.";

    // ───────────────────────── Office (OOXML agile encryption) ─────────────────────────

    private static string UnlockOoxml(string path, string? password, string workDirectory)
    {
        OleCompoundFile ole;
        try
        {
            ole = new OleCompoundFile(path);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            throw new InvalidDataException($"{Path.GetFileName(path)} cannot be read. {ex.Message}");
        }
        var info = ole.Stream("EncryptionInfo");
        var package = ole.Stream("EncryptedPackage");
        if (info.Length < 8 || package.Length == 0)
            return path; // not an encrypted Office document after all: the engines say what is wrong with it

        if ((BinaryPrimitives.ReadUInt16LittleEndian(info), BinaryPrimitives.ReadUInt16LittleEndian(info.AsSpan(2))) is not (4, 4))
            // Agile encryption (Office 2007 and later, AES + SHA-512) is decrypted; the RC4 of older versions is not.
            throw new InvalidDataException($"{Path.GetFileName(path)} is protected with an older kind of password encryption. Remove the password in Word and convert the file again.");
        if (password is null)
            throw Locked(path);

        var unlocked = AgileEncryption.Decrypt(info, package, password)
            ?? throw new DocumentPasswordException(Wrong(path), wrongPassword: true);
        var copy = Path.Combine(workDirectory, Path.GetFileName(path));
        File.WriteAllBytes(copy, unlocked);
        return copy;
    }

    private static bool HasMagic(string path, byte[] magic)
    {
        Span<byte> head = stackalloc byte[8];
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return file.ReadAtLeast(head, magic.Length, throwOnEndOfStream: false) == magic.Length && head.SequenceEqual(magic);
    }
}

/// <summary>
/// The agile encryption of an encrypted OOXML document: keys are derived from the password with iterated SHA-512
/// and the package is decrypted with AES-CBC, one 4096-byte block at a time (MS-OFFCRYPTO). Returns null when the
/// password doesn't open the document: the verifier hash doesn't match.
/// </summary>
internal static class AgileEncryption
{
    // The four block keys the spec mixes into the derivations (MS-OFFCRYPTO 2.3.4.11): verifier input, verifier hash,
    // the document's secret key and the final data key.
    private static readonly byte[] VerifierHashInputKey = [0xFE, 0xA7, 0x2C, 0x3F];
    private static readonly byte[] VerifierHashValueKey = [0x14, 0x6E, 0x0B, 0xE7];
    private static readonly byte[] SecretKeyBlock = [0x96, 0x7E, 0x13, 0x51];
    private static readonly byte[] KeyValueBlock = [0x5A, 0xB9, 0x4A, 0x3D];

    private const int DataBlockSize = 4096;

    public static byte[]? Decrypt(byte[] info, byte[] package, string password)
    {
        var key = Descriptor.Parse(info);
        var passwordBytes = Encoding.Unicode.GetBytes(password);

        var hashInput = DecryptedKey(key.EncryptedVerifierHashInput, key.Salt, key.SpinCount, key.KeyBits, key.BlockSize, VerifierHashInputKey, passwordBytes);
        var verifierHash = DecryptedKey(key.EncryptedVerifierHashValue, key.Salt, key.SpinCount, key.KeyBits, key.BlockSize, VerifierHashValueKey, passwordBytes);
        if (!SHA512.HashData(hashInput).AsSpan(0, key.HashSize).SequenceEqual(verifierHash.AsSpan(0, key.HashSize)))
            return null;

        var secretKey = DecryptedKey(key.EncryptedKeyValue, key.Salt, key.SpinCount, key.KeyBits, key.BlockSize, SecretKeyBlock, passwordBytes);
        var dataKey = SHA512.HashData(secretKey.Concat(KeyValueBlock).ToArray()).AsSpan(0, key.KeyBits / 8).ToArray();

        var cipher = package[8..];
        var size = (int)Math.Min(BitConverter.ToUInt64(package, 0), (ulong)cipher.Length);
        var plain = new byte[size];
        using (var aes = Aes.Create())
        {
            aes.Key = dataKey;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            for (var block = 0; block * DataBlockSize < cipher.Length; block++)
            {
                var offset = block * DataBlockSize;
                var count = Math.Min(DataBlockSize, cipher.Length - offset);
                // A shorter last block is padded to the cipher's block size; what that tail decrypts into is garbage
                // the size prefix keeps out of the result.
                var chunk = count % 16 == 0 ? cipher[offset..(offset + count)] : [.. cipher[offset..(offset + count)], .. new byte[16 - count % 16]];
                aes.IV = Iv(key.DataSalt, key.DataBlockSize, BlockKey(block));
                using var transform = aes.CreateDecryptor();
                var opened = transform.TransformFinalBlock(chunk, 0, chunk.Length);
                Array.Copy(opened, 0, plain, offset, Math.Min(opened.Length, plain.Length - offset));
            }
        }
        return plain;
    }

    private static byte[] BlockKey(int block)
    {
        var key = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(key, block);
        return key;
    }

    /// <summary>An IV is the data salt hashed together with the block key (here the block's number).</summary>
    private static byte[] Iv(byte[] salt, int blockSize, byte[] blockKey) =>
        SHA512.HashData(salt.Concat(blockKey).ToArray()).AsSpan(0, blockSize).ToArray();

    /// <summary>The key a block key picks: the salt and the password hashed round after round, then the block key mixed in.</summary>
    private static byte[] DerivedKey(byte[] salt, byte[] passwordBytes, int spinCount, int keyBits, byte[] blockKey)
    {
        var hash = SHA512.HashData(salt.Concat(passwordBytes).ToArray());
        for (var i = 0; i < spinCount; i++)
        {
            var input = new byte[4 + hash.Length];
            BinaryPrimitives.WriteInt32LittleEndian(input, i);
            hash.CopyTo(input, 4);
            hash = SHA512.HashData(input);
        }
        return SHA512.HashData(hash.Concat(blockKey).ToArray()).AsSpan(0, keyBits / 8).ToArray();
    }

    private static byte[] DecryptedKey(byte[] encrypted, byte[] salt, int spinCount, int keyBits, int blockSize, byte[] blockKey, byte[] passwordBytes)
    {
        using var aes = Aes.Create();
        aes.Key = DerivedKey(salt, passwordBytes, spinCount, keyBits, blockKey);
        aes.IV = Iv(salt, blockSize, blockKey);
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var transform = aes.CreateDecryptor();
        return transform.TransformFinalBlock(encrypted, 0, encrypted.Length);
    }

    /// <summary>The EncryptionInfo stream's XML: the encrypted key that opens the package, and the key that decrypts the data.</summary>
    private sealed record Descriptor(int SpinCount, int KeyBits, int BlockSize, int HashSize, byte[] Salt,
        byte[] EncryptedVerifierHashInput, byte[] EncryptedVerifierHashValue, byte[] EncryptedKeyValue,
        int DataBlockSize, byte[] DataSalt)
    {
        public static Descriptor Parse(byte[] info)
        {
            XDocument xml;
            try
            {
                xml = XDocument.Parse(Encoding.UTF8.GetString(info, 8, info.Length - 8));
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Xml.XmlException)
            {
                throw new InvalidDataException("The document's encryption description cannot be read. The file may be damaged.", ex);
            }
            var encryptedKey = Element(xml, "encryptedKey");
            var keyData = Element(xml, "keyData");
            return new Descriptor(
                Number(encryptedKey, "spinCount"), Number(encryptedKey, "keyBits"), Number(encryptedKey, "blockSize"),
                Number(encryptedKey, "hashSize"), Bytes(encryptedKey, "saltValue"),
                Bytes(encryptedKey, "encryptedVerifierHashInput"), Bytes(encryptedKey, "encryptedVerifierHashValue"),
                Bytes(encryptedKey, "encryptedKeyValue"), Number(keyData, "blockSize"), Bytes(keyData, "saltValue"));
        }

        private static XElement Element(XDocument xml, string name) =>
            xml.Descendants().FirstOrDefault(e => e.Name.LocalName == name && e.Attribute("saltValue") is not null)
            ?? throw new InvalidDataException("The document's encryption description is incomplete. The file may be damaged.");

        private static int Number(XElement element, string name) =>
            int.Parse(element.Attribute(name)?.Value ?? throw new InvalidDataException($"The document's encryption description has no {name}."), System.Globalization.CultureInfo.InvariantCulture);

        private static byte[] Bytes(XElement element, string name) =>
            Convert.FromBase64String(element.Attribute(name)?.Value ?? throw new InvalidDataException($"The document's encryption description has no {name}."));
    }
}

/// <summary>
/// A minimal OLE compound-file reader ([MS-CFB]): enough to pull the EncryptionInfo and EncryptedPackage streams out
/// of the one compound file an encrypted Office document is, the way the AlzReader reads its format.
/// </summary>
internal sealed class OleCompoundFile
{
    private const uint EndOfChain = 0xFFFFFFFE;
    private const uint FreeSector = 0xFFFFFFFF;
    private const int MiniSectorSize = 64;

    private readonly byte[] _data;
    private readonly int _sectorSize;
    private readonly int _miniCutoff;
    private readonly uint[] _fat;
    private readonly uint _rootStart;
    private readonly IReadOnlyList<Entry> _entries;

    public OleCompoundFile(string path)
    {
        _data = File.ReadAllBytes(path);
        if (_data.Length < 512)
            throw new InvalidDataException("The file is not a compound file.");
        var sectorShift = BitConverter.ToUInt16(_data, 0x1E);
        if (sectorShift is not (9 or 12))
            throw new InvalidDataException($"The compound file's sector size ({1 << sectorShift}) is not supported.");
        _sectorSize = 1 << sectorShift;
        _miniCutoff = BitConverter.ToInt32(_data, 0x38);
        _fat = ReadFat();
        _entries = ReadDirectory();
        _rootStart = _entries.FirstOrDefault(e => e.Type == Entry.RootEntry)?.Start
            ?? throw new InvalidDataException("The compound file has no root entry.");
    }

    /// <summary>The named stream of the root storage, or an empty array when the file has none.</summary>
    public byte[] Stream(string name)
    {
        var entry = _entries.FirstOrDefault(e => e.Type == Entry.StreamEntry && e.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        return entry is null ? []
            : entry.Size < _miniCutoff ? ReadMiniStream(entry.Start, (int)entry.Size)
            : ReadChain(entry.Start, (int)entry.Size);
    }

    private uint[] ReadFat()
    {
        // The header's DIFAT names the first 109 FAT sectors; a chain of DIFAT sectors names the rest.
        var sectors = new List<uint>();
        for (var i = 0; i < 109 && 0x4C + i * 4 + 4 <= _data.Length; i++)
            if (BitConverter.ToUInt32(_data, 0x4C + i * 4) is not FreeSector)
                sectors.Add(BitConverter.ToUInt32(_data, 0x4C + i * 4));
        var difatCount = BitConverter.ToUInt32(_data, 0x48);
        if (difatCount > 0)
        {
            var seen = new HashSet<uint>();
            for (var s = BitConverter.ToUInt32(_data, 0x44); s != EndOfChain && s != FreeSector && seen.Add(s); s = BitConverter.ToUInt32(ReadSector(s), _sectorSize - 4))
                for (var i = 0; i < _sectorSize / 4 - 1; i++)
                    if (BitConverter.ToUInt32(ReadSector(s), i * 4) is not FreeSector)
                        sectors.Add(BitConverter.ToUInt32(ReadSector(s), i * 4));
        }
        var fat = new List<uint>();
        foreach (var sector in sectors)
            for (var i = 0; i < _sectorSize / 4; i++)
                fat.Add(BitConverter.ToUInt32(ReadSector(sector), i * 4));
        return [.. fat];
    }

    /// <summary>The sectors of a chain, each FAT entry pointing at the next.</summary>
    private uint[] ChainOf(uint start, IReadOnlyList<uint> fat)
    {
        var chain = new List<uint>();
        var seen = new HashSet<uint>();
        for (var s = start; s != EndOfChain && s != FreeSector; s = fat[(int)s])
        {
            if (s >= fat.Count || !seen.Add(s))
                throw new InvalidDataException("The compound file's sector chain is damaged.");
            chain.Add(s);
        }
        return [.. chain];
    }

    private byte[] ReadChain(uint start, int size)
    {
        var result = new byte[size];
        var read = 0;
        foreach (var sector in ChainOf(start, _fat))
        {
            var take = Math.Min(_sectorSize, size - read);
            Array.Copy(_data, (int)(sector + 1) * _sectorSize, result, read, take);
            read += take;
            if (read >= size)
                break;
        }
        if (read < size)
            throw new InvalidDataException("The compound file's stream is shorter than its size says.");
        return result;
    }

    private byte[] ReadMiniStream(uint start, int size)
    {
        var miniFat = new List<uint>();
        foreach (var sector in ChainOf(BitConverter.ToUInt32(_data, 0x3C), _fat))
        {
            var data = ReadSector(sector);
            for (var i = 0; i + 4 <= data.Length; i += 4)
                miniFat.Add(BitConverter.ToUInt32(data, i));
        }
        // The root entry's stream holds the mini sectors.
        var miniStream = new byte[ChainOf(_rootStart, _fat).Length * _sectorSize];
        var filled = 0;
        foreach (var sector in ChainOf(_rootStart, _fat))
        {
            var take = Math.Min(_sectorSize, miniStream.Length - filled);
            Array.Copy(_data, (int)(sector + 1) * _sectorSize, miniStream, filled, take);
            filled += take;
            if (filled >= miniStream.Length)
                break;
        }
        var result = new byte[size];
        var read = 0;
        var seen = new HashSet<uint>();
        for (var m = start; m != EndOfChain && m != FreeSector && read < size; m = miniFat[(int)m])
        {
            if (m >= miniFat.Count || !seen.Add(m) || (m + 1) * MiniSectorSize > miniStream.Length)
                throw new InvalidDataException("The compound file's mini stream is damaged.");
            var take = Math.Min(MiniSectorSize, size - read);
            Array.Copy(miniStream, (int)m * MiniSectorSize, result, read, take);
            read += take;
        }
        if (read < size)
            throw new InvalidDataException("The compound file's mini stream is shorter than its size says.");
        return result;
    }

    /// <summary>Every directory entry, by name and chain position; the storage tree is not walked.</summary>
    private IReadOnlyList<Entry> ReadDirectory()
    {
        var entries = new List<Entry>();
        foreach (var sector in ChainOf(BitConverter.ToUInt32(_data, 0x30), _fat))
        {
            var data = ReadSector(sector);
            for (var at = 0; at + 128 <= data.Length; at += 128)
            {
                var nameLength = BitConverter.ToUInt16(data, at + 0x40);
                if (nameLength is < 2 or > 64)
                    continue;
                var type = data[at + 0x42];
                if (type is not (Entry.StreamEntry or Entry.RootEntry or Entry.StorageEntry))
                    continue;
                var size = _sectorSize == 512 ? (long)BitConverter.ToUInt32(data, at + 0x78) : BitConverter.ToInt64(data, at + 0x78);
                entries.Add(new Entry(Encoding.Unicode.GetString(data, at, nameLength - 2), type,
                    BitConverter.ToUInt32(data, at + 0x74), size));
            }
        }
        return entries;
    }

    private byte[] ReadSector(uint sector)
    {
        var start = (int)(sector + 1) * _sectorSize;
        if (start + _sectorSize > _data.Length)
            throw new InvalidDataException("The compound file is shorter than its sectors say.");
        return _data.AsSpan(start, _sectorSize).ToArray();
    }

    private sealed record Entry(string Name, int Type, uint Start, long Size)
    {
        public const int StorageEntry = 1;
        public const int StreamEntry = 2;
        public const int RootEntry = 5;
    }
}
