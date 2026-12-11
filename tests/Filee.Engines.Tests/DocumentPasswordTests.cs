// Encrypted PDFs and Word documents: the app asks for the password and tries again until it opens or is cancelled,
// and the password is never part of a message. A PDF that opens without a password (one that only guards changes)
// never asks.

using Filee.Core.Conversion;
using Filee.Core.Presets;
using Filee.Engines.Office;
using static Filee.Engines.Tests.DocumentBuilders;

namespace Filee.Engines.Tests;

public class DocumentPasswordTests(EngineFixture fx) : IClassFixture<EngineFixture>
{
    private const string Password = "s3cret pass-w0rd!";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Preset To(string format) => new() { TargetFormat = format };

    private static string Problems(ConversionJob job) => string.Join("; ", job.Files.Select(f => $"{f.ErrorKey} {f.ErrorDetail}"));

    [Fact]
    public async Task The_typed_password_converts_a_locked_pdf_and_is_tried_on_the_next_one()
    {
        var dir = fx.NewFolder();
        var pdfs = new[] { MakePdf(dir, "locked.pdf", Password), MakePdf(dir, "other.pdf", Password) };
        var asked = new List<DocumentPasswordRequest>();

        var job = await fx.ConvertAsync(pdfs, To("png"), askDocumentPassword: (request, _) =>
        {
            asked.Add(request);
            return Task.FromResult<string?>(Password);
        });

        Assert.True(job.State == JobState.Completed, Problems(job));
        Assert.Equal(["locked", "other"], job.Outputs.Select(Path.GetFileNameWithoutExtension).Order());
        // Kept only while the job runs.
        Assert.Null(job.DocumentPassword);
        // Asked once: the other PDF opened with the password that worked. Either may ask first, as files run in
        // parallel.
        var request = Assert.Single(asked);
        Assert.False(request.WrongPassword);
    }

    [Fact]
    public async Task A_wrong_password_is_asked_again_and_giving_up_fails_the_file()
    {
        var dir = fx.NewFolder();
        var pdf = MakePdf(dir, "locked.pdf", Password);
        var answers = new Queue<string?>(["wrong one", Password]);
        var asked = new List<DocumentPasswordRequest>();
        Task<string?> Answer(DocumentPasswordRequest request, CancellationToken _)
        {
            asked.Add(request);
            return Task.FromResult(answers.Dequeue());
        }

        var job = await fx.ConvertAsync([pdf], To("png"), askDocumentPassword: Answer);

        Assert.True(job.State == JobState.Completed, Problems(job));
        Assert.Equal([false, true], asked.Select(r => r.WrongPassword));

        answers = new Queue<string?>(["wrong one", null]);
        asked.Clear();
        job = await fx.ConvertAsync([pdf], To("png"), askDocumentPassword: Answer);

        Assert.Equal(JobState.Failed, job.State);
        Assert.Contains("password is wrong", job.Files[0].ErrorDetail);
        Assert.DoesNotContain("wrong one", job.Files[0].ErrorDetail);
    }

    [Fact]
    public async Task Cancelling_while_asked_ends_as_cancelled()
    {
        var dir = fx.NewFolder();
        var pdf = MakePdf(dir, "locked.pdf", Password);
        ConversionJob? running = null;

        var job = await fx.ConvertAsync([pdf], To("png"), askDocumentPassword: (_, _) =>
        {
            running!.Cancel();
            return Task.FromResult<string?>(null);
        }, onJob: j => running = j);

        Assert.Equal(JobState.Cancelled, job.State);
    }

    [Fact]
    public async Task Without_a_window_to_ask_in_it_fails_as_before()
    {
        var dir = fx.NewFolder();
        var pdf = MakePdf(dir, "locked.pdf", Password);

        var job = await fx.ConvertAsync([pdf], To("png"));

        Assert.Equal(JobState.Failed, job.State);
        Assert.Contains("password-protected", job.Files[0].ErrorDetail);
    }

    [Fact]
    public async Task A_pdf_without_a_password_never_asks()
    {
        var dir = fx.NewFolder();
        var pdf = MakePdf(dir, "plain.pdf");
        var asked = new List<DocumentPasswordRequest>();

        var job = await fx.ConvertAsync([pdf], To("png"), askDocumentPassword: (request, _) =>
        {
            asked.Add(request);
            return Task.FromResult<string?>(null);
        });

        Assert.True(job.State == JobState.Completed, Problems(job));
        Assert.Empty(asked);
    }

    [Fact]
    public async Task The_unlocked_copy_is_the_original_document()
    {
        var dir = fx.NewFolder();
        var zip = MakeDocxZip();
        var docx = MakeLockedDocx(dir, "locked.docx", Password, zip);
        var work = Directory.CreateDirectory(Path.Combine(dir, "work")).FullName;

        var copy = await new DocumentUnlocker().UnlockAsync(docx, "docx", Password, work, Ct);

        Assert.NotEqual(docx, copy);
        Assert.Equal(zip, await File.ReadAllBytesAsync(copy, Ct));
    }

    [Fact]
    public async Task The_typed_password_converts_a_locked_word_document()
    {
        var dir = fx.NewFolder();
        var zip = MakeDocxZip();
        var docx = MakeLockedDocx(dir, "locked.docx", Password, zip);
        var asked = new List<DocumentPasswordRequest>();

        var job = await fx.ConvertAsync([docx], To("epub"), askDocumentPassword: (request, _) =>
        {
            asked.Add(request);
            return Task.FromResult<string?>(Password);
        });

        Assert.True(job.State == JobState.Completed, Problems(job));
        var output = Assert.Single(job.Outputs);
        Assert.Equal("locked.epub", Path.GetFileName(output));
        Assert.Null(job.DocumentPassword);
        Assert.False(Assert.Single(asked).WrongPassword);
    }

    [Fact]
    public async Task A_locked_word_document_fails_without_a_password()
    {
        var dir = fx.NewFolder();
        var docx = MakeLockedDocx(dir, "locked.docx", Password, MakeDocxZip());

        var job = await fx.ConvertAsync([docx], To("epub"));

        Assert.Equal(JobState.Failed, job.State);
        Assert.Contains("password-protected", job.Files[0].ErrorDetail);
    }

    [Fact]
    public async Task An_unlocked_word_document_converts_without_asking()
    {
        var dir = fx.NewFolder();
        var docx = Path.Combine(dir, "plain.docx");
        await File.WriteAllBytesAsync(docx, MakeDocxZip(), Ct);
        var asked = new List<DocumentPasswordRequest>();

        var job = await fx.ConvertAsync([docx], To("epub"), askDocumentPassword: (request, _) =>
        {
            asked.Add(request);
            return Task.FromResult<string?>(null);
        });

        Assert.True(job.State == JobState.Completed, Problems(job));
        Assert.Empty(asked);
    }
}
