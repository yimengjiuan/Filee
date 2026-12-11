// Unpacks Android OTA payloads (payload.bin) into a folder of partition images (boot.img, ...) with Filee's own copy
// of payload-dumper-go (engines/payload-dumper-go, Apache-2.0, separate process). A copy installed on the system is
// never used. See docs/ENGINES.md.

using Filee.Core.Conversion;
using Filee.Core.Formats;
using Filee.Engines.Infrastructure;

namespace Filee.Engines.Archives;

/// <summary>The Android payload engine.</summary>
public sealed class PayloadDumperConverter : IConverter
{
    private PayloadDumper? _dumper;

    public string Id => "payload";
    public string DisplayName => "payload-dumper-go";

    /// <summary>payload-dumper-go already extracts partitions in parallel; two jobs at once keep the disk busy without thrashing it.</summary>
    public int MaxParallelism => 2;

    public IReadOnlyList<ConversionEdge> Edges { get; } =
    [
        new("payload", FormatRegistry.Folder),
    ];

    public EngineStatus GetStatus()
    {
        _dumper = PayloadDumper.Locate();
        return _dumper is null ? EngineStatus.Unavailable("engine.reason.not_installed") : EngineStatus.Available(_dumper.Executable);
    }

    public async Task<IReadOnlyList<string>> ConvertAsync(ConversionStep step, IProgress<double>? progress, CancellationToken cancellationToken)
    {
        var dumper = _dumper ??= PayloadDumper.Locate()
            ?? throw new ConversionRefusedException("engine.reason.not_installed");
        var output = step.Output.Allocate("");
        if (output is null)
            return [];

        // Extracted into a hidden folder next to the output (same drive, so the final move is instant) and moved into
        // place only when complete, as the archive engine does.
        var staging = Path.Combine(Path.GetDirectoryName(output)!, $".{Path.GetFileName(output)}.filee-{Guid.NewGuid().ToString("N")[..8]}");
        Directory.CreateDirectory(staging).Attributes |= FileAttributes.Hidden;
        try
        {
            using (ProgressEstimate.Start(progress, TypicalDuration(step.InputPath), 0.02, 0.95))
                await dumper.ExtractAsync(step.InputPath, staging, cancellationToken);
            ArchiveFiles.MoveFolder(staging, output);
            progress?.Report(1);
            return [output];
        }
        finally
        {
            ArchiveFiles.TryDeleteFolder(staging);
        }
    }

    /// <summary>Expected duration of unpacking for the progress estimate (~60 MB/s).</summary>
    private static TimeSpan TypicalDuration(string path) =>
        TimeSpan.FromSeconds(Math.Max(0.5, new FileInfo(path).Length / 60e6));
}

/// <summary>Filee's own copy of the payload-dumper-go console program.</summary>
internal sealed class PayloadDumper(string executable)
{
    /// <summary>A payload holds whole system partitions; the timeout only ends a process that hangs.</summary>
    private static readonly TimeSpan Timeout = TimeSpan.FromHours(6);

    public string Executable { get; } = executable;

    /// <summary>
    /// Filee's own copy (engines/payload-dumper-go), never one installed on the system. The 64-bit build runs on a
    /// 64-bit operating system, the 32-bit one elsewhere.
    /// </summary>
    public static PayloadDumper? Locate()
    {
        if (EngineEnvironment.FindBundled("payload-dumper-go") is not { } folder)
            return null;
        var exe = OperatingSystem.IsWindows() ? ".exe" : "";
        var preferred = Environment.Is64BitOperatingSystem ? "payload-dumper-go-64" : "payload-dumper-go-32";
        var fallback = Environment.Is64BitOperatingSystem ? "payload-dumper-go-32" : "payload-dumper-go-64";
        return EngineEnvironment.FirstExisting(
            Path.Combine(folder, preferred + exe), Path.Combine(folder, fallback + exe)) is { } path
            ? new PayloadDumper(path)
            : null;
    }

    /// <summary>Unpacks every partition of <paramref name="payload"/> into <paramref name="outputDirectory"/>.</summary>
    public async Task ExtractAsync(string payload, string outputDirectory, CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunAsync(Executable,
            ["-o", Path.GetFullPath(outputDirectory), "--", Path.GetFullPath(payload)], Timeout, cancellationToken);
        if (result.ExitCode is not 0)
            throw Failure(payload, result);
    }

    /// <summary>Turns a failed run into an exception with a message users understand.</summary>
    private static Exception Failure(string payload, ProcessResult result)
    {
        var name = Path.GetFileName(payload);
        var text = result.StandardError + "\n" + result.StandardOutput;
        var reason = text.Split('\n').Select(l => l.Trim())
            .FirstOrDefault(l => l.StartsWith("Error", StringComparison.OrdinalIgnoreCase));
        if (reason is not null && reason.Contains("neither a payload.bin", StringComparison.OrdinalIgnoreCase))
            return new InvalidDataException($"{name} is not a valid Android OTA payload.");
        return new InvalidOperationException(
            $"payload-dumper-go could not unpack {name} (exit {result.ExitCode}). {reason ?? text.Trim()}".Trim());
    }
}
