using System.Windows;

namespace ProxyDesk;

public partial class ProfileEditorWindow : Window
{
    private readonly ProxyProfile _original;
    private readonly bool _canKeep;
    internal ProxyProfile? Result { get; private set; }

    internal ProfileEditorWindow(ProxyProfile profile, string? warning)
    {
        InitializeComponent();
        _original = profile;
        _canKeep = warning == null && profile.Server.Length > 0;
        NameInput.Text = profile.Name;
        Message.Text = warning ?? (_canKeep ? "Для замены подключения вставьте новую ссылку или JSON." : "");
        Loaded += (_, _) => SourceInput.Focus();
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var profile = _canKeep && string.IsNullOrWhiteSpace(SourceInput.Text)
                ? _original : ProfileImport.Parse(SourceInput.Text);
            Result = (profile with { Id = _original.Id, Name = string.IsNullOrWhiteSpace(NameInput.Text) ? profile.Name : NameInput.Text }).Validate();
            SourceInput.Clear();
            DialogResult = true;
        }
        catch (ProxyException error) { Message.Text = error.Message; }
    }
}
