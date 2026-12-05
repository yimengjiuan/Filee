// Builds document test inputs in code: PDFs written and encrypted with PDFsharp (like PdfFinishing does), and
// password-protected OOXML documents built per their format documentation ([MS-CFB], [MS-OFFCRYPTO]) — the same
// way the DocumentUnlocker reads them, so the test also covers its compound-file reader.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using PdfSharp.Drawing;
using PdfSharp.Pdf;

namespace Filee.Engines.Tests;

internal static class DocumentBuilders
{
    /// <summary>A one-page PDF, encrypted with the password (PDFsharp's AES-256, like the preset PDF password writes).</summary>
    public static string MakePdf(string folder, string name, string? password = null)
    {
        var path = Path.Combine(folder, name);
        using var document = new PdfDocument();
        var page = document.AddPage();
        using (var gfx = XGraphics.FromPdfPage(page))
            gfx.DrawRectangle(XPens.Black, 40, 40, 200, 100);
        if (password is not null)
        {
            document.SecuritySettings.UserPassword = password;
            document.SecuritySettings.OwnerPassword = password;
            document.SecurityHandler.SetEncryptionToV5();
        }
        document.Save(path);
        return path;
    }

    /// <summary>A smallest valid DOCX (one paragraph of text), as raw bytes.</summary>
    public static byte[] MakeDocxZip()
    {
        const string types =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
            "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
            "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>" +
            "<Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
            "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>" +
            "</Types>";
        const string rels =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
            "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>" +
            "</Relationships>";
        const string document =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">" +
            "<w:body><w:p><w:r><w:t>Filee document test</w:t></w:r></w:p></w:body></w:document>";

        using var zip = new MemoryStream();
        using (var archive = new System.IO.Compression.ZipArchive(zip, System.IO.Compression.ZipArchiveMode.Create))
        {
            Put(archive, "[Content_Types].xml", types);
            Put(archive, "_rels/.rels", rels);
            Put(archive, "word/document.xml", document);
        }
        return zip.ToArray();

        static void Put(System.IO.Compression.ZipArchive archive, string name, string content)
        {
            var entry = archive.CreateEntry(name);
            using var stream = entry.Open();
            stream.Write(Encoding.UTF8.GetBytes(content));
        }
    }

    /// <summary>
    /// Saves the DOCX zip as a password-protected document, the way Word's "Encrypt with Password" does: an OLE
    /// compound file whose EncryptionInfo describes agile encryption (SHA-512, AES) and whose EncryptedPackage holds
    /// the encrypted zip. The EncryptionInfo is stored in the mini stream, the package in FAT sectors.
    /// </summary>
    public static string MakeLockedDocx(string folder, string name, string password, byte[] zip)
    {
        var (info, package) = Encrypt(zip, password);
        var path = Path.Combine(folder, name);
        WriteCompoundFile(path, info, package);
        return path;
    }

    /// <summary>The EncryptionInfo and EncryptedPackage streams of an agile-encrypted document ([MS-OFFCRYPTO]).</summary>
    private static (byte[] Info, byte[] Package) Encrypt(byte[] zip, string password)
    {
        var keySalt = RandomBytes(16);
        var dataSalt = RandomBytes(16);
        var hashInput = RandomBytes(64);
        var secretKey = RandomBytes(32);
        const int spinCount = 100000, keyBits = 256, blockSize = 16, hashSize = 64;

        var hash = SHA512.HashData(hashInput);
        var verifierInput = AesCbc(hashInput, keySalt, spinCount, keyBits, blockSize, VerifierHashInputKey, password);
        var verifierHash = AesCbc(hash, keySalt, spinCount, keyBits, blockSize, VerifierHashValueKey, password);
        var encryptedKeyValue = AesCbc(secretKey, keySalt, spinCount, keyBits, blockSize, SecretKeyBlock, password);
        var dataKey = SHA512.HashData(secretKey.Concat(KeyValueBlock).ToArray()).AsSpan(0, keyBits / 8).ToArray();

        // The package: its zip length, then AES-CBC one 4096-byte block at a time, each with the IV its number picks.
        var cipher = new List<byte>(zip.Length + 32);
        using (var aes = Aes.Create())
        {
            aes.Key = dataKey;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            for (var block = 0; block * 4096 < zip.Length; block++)
            {
                var offset = block * 4096;
                var count = Math.Min(4096, zip.Length - offset);
                var chunk = count % 16 == 0 ? zip[offset..(offset + count)] : [.. zip[offset..(offset + count)], .. new byte[16 - count % 16]];
                aes.IV = Iv(dataSalt, blockSize, block);
                using var transform = aes.CreateEncryptor();
                cipher.AddRange(transform.TransformFinalBlock(chunk, 0, chunk.Length));
            }
        }
        // Word writes the package stream at least as large as the mini stream cutoff (a real zip is), so it lives in
        // FAT sectors, not in the mini stream; the padding is zeros the package's size prefix keeps out of the zip.
        var package = new byte[Math.Max(4096, 8 + cipher.Count)];
        BitConverter.GetBytes((ulong)zip.Length).CopyTo(package, 0);
        cipher.CopyTo(package, 8);

        var xml = XDocument.Parse(
            "<encryption xmlns=\"http://schemas.microsoft.com/office/2006/encryption\">" +
            $"<keyData saltSize=\"16\" blockSize=\"{blockSize}\" keyBits=\"{keyBits}\" hashSize=\"{hashSize}\" " +
            "cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" " +
            $"saltValue=\"{Convert.ToBase64String(dataSalt)}\"/>" +
            $"<dataIntegrity encryptedHmacKey=\"{Convert.ToBase64String(RandomBytes(64))}\" " +
            $"encryptedHmacValue=\"{Convert.ToBase64String(RandomBytes(64))}\"/>" +
            "<keyEncryptors><keyEncryptor uri=\"http://schemas.microsoft.com/office/2006/keyEncryptor/password\">" +
            $"<encryptedKey spinCount=\"{spinCount}\" saltSize=\"16\" blockSize=\"{blockSize}\" keyBits=\"{keyBits}\" " +
            $"hashSize=\"{hashSize}\" cipherAlgorithm=\"AES\" cipherChaining=\"ChainingModeCBC\" hashAlgorithm=\"SHA512\" " +
            $"saltValue=\"{Convert.ToBase64String(keySalt)}\" " +
            $"encryptedVerifierHashInput=\"{Convert.ToBase64String(verifierInput)}\" " +
            $"encryptedVerifierHashValue=\"{Convert.ToBase64String(verifierHash)}\" " +
            $"encryptedKeyValue=\"{Convert.ToBase64String(encryptedKeyValue)}\"/>" +
            "</keyEncryptor></keyEncryptors></encryption>").ToString();
        // The EncryptionInfo stream: version 4.4 and 4 reserved bytes, then the XML, padded with spaces (which an
        // XML parser accepts) to whole 64-byte mini sectors.
        var xmlBytes = Encoding.UTF8.GetBytes(xml);
        var info = new byte[(8 + xmlBytes.Length + 63) / 64 * 64];
        BinaryPrimitives.WriteUInt16LittleEndian(info.AsSpan(0), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(info.AsSpan(2), 4);
        xmlBytes.CopyTo(info, 8);
        for (var i = 8 + xmlBytes.Length; i < info.Length; i++)
            info[i] = (byte)' ';
        return (info, package);
    }

    private static readonly byte[] VerifierHashInputKey = [0xFE, 0xA7, 0x2C, 0x3F];
    private static readonly byte[] VerifierHashValueKey = [0x14, 0x6E, 0x0B, 0xE7];
    private static readonly byte[] SecretKeyBlock = [0x96, 0x7E, 0x13, 0x51];
    private static readonly byte[] KeyValueBlock = [0x5A, 0xB9, 0x4A, 0x3D];

    private static byte[] Iv(byte[] salt, int blockSize, int block) =>
        SHA512.HashData(salt.Concat(BitConverter.GetBytes(block)).ToArray()).AsSpan(0, blockSize).ToArray();

    private static byte[] DerivedKey(byte[] salt, string password, int spinCount, int keyBits, byte[] blockKey)
    {
        var hash = SHA512.HashData(salt.Concat(Encoding.Unicode.GetBytes(password)).ToArray());
        for (var i = 0; i < spinCount; i++)
        {
            var input = new byte[4 + hash.Length];
            BinaryPrimitives.WriteInt32LittleEndian(input, i);
            hash.CopyTo(input, 4);
            hash = SHA512.HashData(input);
        }
        return SHA512.HashData(hash.Concat(blockKey).ToArray()).AsSpan(0, keyBits / 8).ToArray();
    }

    private static byte[] AesCbc(byte[] plain, byte[] salt, int spinCount, int keyBits, int blockSize, byte[] blockKey, string password)
    {
        using var aes = Aes.Create();
        aes.Key = DerivedKey(salt, password, spinCount, keyBits, blockKey);
        aes.IV = SHA512.HashData(salt.Concat(blockKey).ToArray()).AsSpan(0, blockSize).ToArray();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var transform = aes.CreateEncryptor();
        return transform.TransformFinalBlock(plain, 0, plain.Length);
    }

    private static byte[] RandomBytes(int count)
    {
        var bytes = new byte[count];
        RandomNumberGenerator.Fill(bytes);
        return bytes;
    }

    // ───────────────────────── The compound file ([MS-CFB]) ─────────────────────────

    private const int Sector = 512;
    private const uint EndOfChain = 0xFFFFFFFE;
    private const uint FreeSector = 0xFFFFFFFF;

    /// <summary>
    /// Writes a version-3 compound file with two streams: the EncryptionInfo in the mini stream (it is smaller than
    /// the 4096-byte cutoff), the EncryptedPackage in FAT sectors. Just enough of the format for the test.
    /// </summary>
    private static void WriteCompoundFile(string path, byte[] info, byte[] package)
    {
        var packageSectors = (package.Length + Sector - 1) / Sector;
        var miniSectors = (info.Length + 63) / 64;
        var miniStreamSectors = (miniSectors * 64 + Sector - 1) / Sector;
        var miniFatSectors = 1;
        var directorySectors = 1;
        // Sector numbers: the FAT is sector 0 (right behind the header), then the package, the root entry's mini
        // stream, the miniFAT, the directory.
        var fatAt = 0;
        var packageAt = fatAt + 1;
        var miniStreamAt = packageAt + packageSectors;
        var miniFatAt = miniStreamAt + miniStreamSectors;
        var directoryAt = miniFatAt + miniFatSectors;
        var total = directoryAt + directorySectors;

        var fat = new uint[total * Sector / 4];
        void Chain(int start, int count)
        {
            for (var i = 0; i < count - 1; i++)
                fat[start + i] = (uint)(start + i + 1);
            if (count > 0)
                fat[start + count - 1] = EndOfChain;
        }
        Chain(packageAt, packageSectors);
        Chain(miniStreamAt, miniStreamSectors);
        Chain(miniFatAt, miniFatSectors);
        Chain(directoryAt, directorySectors);
        fat[fatAt] = EndOfChain; // the FAT sector names itself as taken

        using var file = new FileStream(path, FileMode.Create, FileAccess.Write);
        using var w = new BinaryWriter(file);
        void Seek(int at) => w.Seek(at, SeekOrigin.Begin);
        void Write(uint[] words)
        {
            var bytes = new byte[words.Length * 4];
            for (var i = 0; i < words.Length; i++)
                BitConverter.GetBytes(words[i]).CopyTo(bytes, i * 4);
            w.Write(bytes);
        }

        // The header: FAT sector in the DIFAT, then the chains' entries.
        var signature = new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        w.Write(signature);
        Seek(0x4C);
        var difat = new uint[109];
        difat[0] = (uint)fatAt;
        for (var i = 1; i < 109; i++)
            difat[i] = FreeSector;
        Write(difat);
        Seek(Sector);
        Write(fat[..(Sector / 4)]); // one FAT sector holds every sector of this small file

        // The EncryptedPackage, in FAT sectors.
        Seek((packageAt + 1) * Sector);
        w.Write(Padded(package, packageSectors * Sector));

        // The mini stream (the EncryptionInfo's mini sectors), the miniFAT and the directory.
        Seek((miniStreamAt + 1) * Sector);
        w.Write(info);
        Seek((miniFatAt + 1) * Sector);
        var miniFat = new uint[128];
        for (var m = 0; m < miniSectors; m++)
            miniFat[m] = m + 1 < miniSectors ? (uint)(m + 1) : EndOfChain;
        for (var m = miniSectors; m < 128; m++)
            miniFat[m] = FreeSector;
        Write(miniFat);

        Seek((directoryAt + 1) * Sector);
        // The root entry's stream is the container of the mini stream ([MS-CFB] 1.5).
        WriteEntry(w, "Root Entry", EntryRoot, child: 1, start: (uint)miniStreamAt, size: miniSectors * 64L);
        WriteEntry(w, "EncryptionInfo", EntryStream, child: FreeSector, start: 0, size: info.Length); // mini sector 0 starts its chain
        WriteEntry(w, "EncryptedPackage", EntryStream, child: FreeSector, start: (uint)packageAt, size: package.Length);
        WriteEntry(w, "", 0, child: FreeSector, start: 0, size: 0);

        // The header's own fields.
        Seek(0);
        w.Write(signature);
        Seek(0x18);
        w.Write((ushort)0x003E);
        w.Write((ushort)0x0003);
        w.Write((ushort)0xFFFE);
        w.Write((ushort)9);   // sector shift
        w.Write((ushort)6);   // mini sector shift
        Seek(0x2C);
        w.Write(1u);                    // FAT sectors
        w.Write((uint)directoryAt);
        Seek(0x38);
        w.Write(4096u);                 // mini stream cutoff
        w.Write((uint)miniFatAt);       // first miniFAT sector
        w.Write(1u);                    // miniFAT sectors
        w.Write(EndOfChain);            // first DIFAT sector
        w.Write(0u);                    // DIFAT sectors
    }

    private const int EntryRoot = 5;
    private const int EntryStream = 2;

    private static void WriteEntry(BinaryWriter w, string name, int type, uint child, uint start, long size)
    {
        var at = (int)w.BaseStream.Position;
        w.Write(Encoding.Unicode.GetBytes(name + "\0"));
        w.Seek(at + 0x40, SeekOrigin.Begin);
        w.Write((ushort)((name.Length + 1) * 2));
        w.Seek(at + 0x42, SeekOrigin.Begin);
        w.Write((byte)type);
        w.Write((byte)1); // black
        w.Seek(at + 0x44, SeekOrigin.Begin);
        w.Write(FreeSector);
        w.Write(FreeSector);
        w.Write(child);
        w.Seek(at + 0x74, SeekOrigin.Begin);
        w.Write(start);
        w.Write((ulong)size);
        w.Seek(at + 128, SeekOrigin.Begin);
    }

    private static byte[] Padded(byte[] data, int length) => data.Length == length ? data : [.. data, .. new byte[length - data.Length]];
}
