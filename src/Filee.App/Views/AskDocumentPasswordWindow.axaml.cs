using Avalonia.Controls;
using Avalonia.Interactivity;
using Filee.App.Services;

namespace Filee.App.Views;

/// <summary>Asks for the password of an encrypted PDF or Word document. <see cref="Result"/> is null when cancelled.</summary>
public partial class AskDocumentPasswordWindow : Window
{
    public AskDocumentPasswordWindow()
    {
        InitializeComponent();
        Motion.Track(this);
        UiZoom.Track(this);
        PasswordBox.TextChanged += (_, _) => OpenButton.IsEnabled = !string.IsNullOrEmpty(PasswordBox.Text);
        Opened += (_, _) => PasswordBox.Focus();
    }

    public AskDocumentPasswordWindow(string documentPath, bool wrongPassword) : this()
    {
        FileNameText.Text = Path.GetFileName(documentPath);
        ToolTip.SetTip(FileNameText, documentPath);
        WrongText.IsVisible = wrongPassword;
    }

    public string? Result { get; private set; }

    private void OnOpen(object? sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(PasswordBox.Text)) return;
        Result = PasswordBox.Text;
        Close();
    }

    private void OnCancel(object? sender, RoutedEventArgs e) => Close();
}
