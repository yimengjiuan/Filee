// The password of an encrypted PDF or Word (Office) document: asked while the job runs, kept on the job in memory
// only, never on the preset (presets go into history and exports), never in a message or the log. Unlocks like the
// archive password (#1791): the document is decrypted into the job's work directory and the copy converts.

namespace Filee.Core.Conversion;

/// <summary>A password typed for an encrypted document. Shows as "(hidden)" wherever it is printed, a record's text included.</summary>
public sealed class DocumentPassword(string value)
{
    public string Value { get; } = value;

    public override string ToString() => "(hidden)";
}

/// <summary>What the password window is told: which document, and whether the password just tried was wrong.</summary>
public sealed record DocumentPasswordRequest(string DocumentPath, bool WrongPassword);

/// <summary>
/// A document needs a password: none was given (<see cref="WrongPassword"/> false), or the one given doesn't open it.
/// A file that isn't asked about fails with its message, like other document errors.
/// </summary>
public sealed class DocumentPasswordException(string message, bool wrongPassword) : IOException(message)
{
    public bool WrongPassword { get; } = wrongPassword;
}

/// <summary>
/// Opens envelopes of a different kind: PDFs and Office documents that only their password can read. The job queue
/// asks for the password, the engine writes a decrypted copy into the job's work directory, and the route converts
/// the copy. A document that opens without a password (a PDF protected against changes only) is never touched.
/// </summary>
public interface IDocumentUnlocker
{
    /// <summary>True for a file this can unlock when it is locked; cheap, so every document of a job is asked.</summary>
    bool CanUnlock(string path, string format);

    /// <summary>
    /// Writes a decrypted copy of <paramref name="path"/> into <paramref name="workDirectory"/> and returns its path,
    /// or returns <paramref name="path"/> unchanged when the file opens without a password. Throws
    /// <see cref="DocumentPasswordException"/> when it is locked and <paramref name="password"/> doesn't open it.
    /// </summary>
    Task<string> UnlockAsync(string path, string format, string? password, string workDirectory, CancellationToken cancellationToken);
}
