using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace ProxyDesk;

public partial class MainWindow : Window
{
    private readonly CancellationTokenSource _shutdown = new();
    private readonly TrayIcons _trayIcons = new();
    private readonly ProfileStore _store;
    private readonly Forms.NotifyIcon _tray;
    private readonly Forms.ToolStripMenuItem _trayConnect;
    private Task _transition = Task.CompletedTask;
    private ProxyEngine? _engine;
    private bool _closing;
    private bool _allowClose;
    private int _attempt;
    private ProfileSettings _settings = ProfileSettings.Empty();
    private bool _profilesReady;
    private bool _refreshingProfiles;
    private bool _busy;

    public ObservableCollection<string> Log { get; } = new();

    public MainWindow() : this(new ProfileStore())
    {
    }

    internal MainWindow(ProfileStore store)
    {
        _store = store;
        InitializeComponent();
        DataContext = this;
        try
        {
            _settings = _store.Load();
            _profilesReady = true;
        }
        catch (ProxyException error)
        {
            AddLog(error.Message);
        }
        RefreshProfiles();
        LocalPortInput.Text = _settings.LocalPort.ToString();
        LocalPortInput.TextChanged += (_, _) => ShowLocalAddress(LocalPortInput.Text);
        ShowLocalAddress(LocalPortInput.Text);

        var trayMenu = new Forms.ContextMenuStrip();
        trayMenu.Items.Add("Открыть Proxy Desk", null, (_, _) => Dispatcher.InvokeAsync(ShowFromTray));
        _trayConnect = new Forms.ToolStripMenuItem("Подключить");
        _trayConnect.Click += (_, _) => Dispatcher.InvokeAsync(TrayToggle);
        trayMenu.Items.Add(_trayConnect);
        trayMenu.Items.Add("Выход", null, (_, _) => Dispatcher.InvokeAsync(Close));

        _tray = new Forms.NotifyIcon { Icon = _trayIcons.Idle, ContextMenuStrip = trayMenu };
        _tray.DoubleClick += (_, _) => Dispatcher.InvokeAsync(ShowFromTray);
        SetState("Отключено");
        _tray.Visible = true;
    }

    private void Connect_Click(object sender, RoutedEventArgs e) => TrayToggle();

    private SavedProfile? SelectedProfile => ProfileInput.SelectedItem as SavedProfile;

    private void RefreshProfiles()
    {
        _refreshingProfiles = true;
        ProfileInput.ItemsSource = _settings.Profiles;
        ProfileInput.SelectedItem = _settings.Profiles.FirstOrDefault(x => x.Profile.Id == _settings.SelectedId);
        _refreshingProfiles = false;
    }

    private void StoreSettings(ProfileSettings proposed)
    {
        if (proposed == _settings) return;
        _store.Save(proposed);
        _settings = proposed;
    }

    private void AddProfile_Click(object sender, RoutedEventArgs e) => EditProfile(null, duplicate: false);
    private void EditProfile_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedProfile is { } saved) EditProfile(saved, duplicate: false);
    }
    private void DuplicateProfile_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedProfile is { } saved) EditProfile(saved, duplicate: true);
    }

    private void EditProfile(SavedProfile? saved, bool duplicate)
    {
        ProxyProfile profile;
        string? warning = null;
        if (saved is null)
        {
            profile = new ProxyProfile(Guid.NewGuid(), "", ProxyProtocol.Https, "", 443);
        }
        else
        {
            try { profile = ProfileStore.Unlock(saved); }
            catch (ProxyException error)
            {
                profile = saved.Profile;
                warning = error.Message;
            }
            if (duplicate)
                profile = profile with { Id = Guid.NewGuid(), Name = profile.Name.Length <= 92 ? profile.Name + " (копия)" : "Копия профиля" };
        }

        var editor = new ProfileEditorWindow(profile, warning) { Owner = this, Title = saved is null ? "Новый профиль" : "Профиль" };
        if (editor.ShowDialog() != true || editor.Result is not { } result) return;

        try
        {
            var protectedProfile = ProfileStore.Protect(result);
            var profiles = _settings.Profiles.ToList();
            var index = profiles.FindIndex(x => x.Profile.Id == result.Id);
            if (index >= 0) profiles[index] = protectedProfile;
            else profiles.Add(protectedProfile);
            StoreSettings(_settings with { Profiles = profiles, SelectedId = result.Id });
            RefreshProfiles();
            SetState("Отключено");
            AddLog("Профиль сохранён.");
        }
        catch (ProxyException error)
        {
            AddLog(error.Message);
            MessageBox.Show(this, error.Message, "Профиль", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void DeleteProfile_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedProfile is not { } saved ||
            MessageBox.Show(this, $"Удалить профиль «{saved.Profile.Name}»?", "Удаление профиля",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;

        try
        {
            var profiles = _settings.Profiles.Where(x => x.Profile.Id != saved.Profile.Id).ToList();
            StoreSettings(_settings with { Profiles = profiles, SelectedId = profiles.FirstOrDefault()?.Profile.Id });
            RefreshProfiles();
            SetState("Отключено");
            AddLog("Профиль удалён.");
        }
        catch (ProxyException error)
        {
            AddLog(error.Message);
        }
    }

    private void Profile_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_refreshingProfiles || !_profilesReady || _closing || !_transition.IsCompleted || SelectedProfile is not { } saved)
            return;
        _transition = SwitchAsync(saved);
    }

    private async Task SwitchAsync(SavedProfile selected)
    {
        var oldSelection = _settings.SelectedId;
        try
        {
            var target = _engine is null ? null : ProfileStore.Unlock(selected).Validate();
            StoreSettings(_settings with { SelectedId = selected.Profile.Id });
            if (target is null)
            {
                SetState("Отключено");
                return;
            }

            await DisconnectAsync(switching: true);
            if (!_closing)
                await ConnectAsync(target, _settings.LocalPort);
        }
        catch (ProxyException error)
        {
            RefreshProfiles();
            SetState(_engine is null ? "Ошибка профиля" : "Локальный прокси запущен", failed: _engine is null);
            AddLog(error.Message);
        }
        catch (Win32Exception)
        {
            try { StoreSettings(_settings with { SelectedId = oldSelection }); }
            catch (ProxyException error) { AddLog(error.Message); }
            RefreshProfiles();
            SetState("Ошибка остановки", failed: true);
            AddLog("Windows не удалось остановить sing-box. Подключение может продолжать работать с прежним профилем.");
        }
        catch (OperationCanceledException) when (_closing)
        {
        }
    }

    private void TrayToggle()
    {
        if (_closing || !_transition.IsCompleted)
            return;

        if (_engine is null && !IsVisible)
            ShowFromTray();

        _transition = ToggleAsync();
    }

    private async Task ToggleAsync()
    {
        if (_engine is not null)
        {
            try
            {
                await DisconnectAsync();
            }
            catch (Win32Exception)
            {
                SetState("Ошибка остановки", failed: true);
                AddLog("Windows не удалось остановить sing-box.");
            }
            return;
        }

        try
        {
            if (SelectedProfile is not { } selected)
                return;
            var profile = ProfileStore.Unlock(selected).Validate();
            var localPort = ProxyProfile.ParsePort(LocalPortInput.Text, "Локальный порт");
            StoreSettings(_settings with { LocalPort = localPort });
            LocalPortInput.Text = localPort.ToString();
            await ConnectAsync(profile, localPort);
        }
        catch (ProxyException error)
        {
            SetState("Ошибка подключения", failed: true);
            AddLog(error.Message);
        }
        catch (OperationCanceledException) when (_closing)
        {
        }
    }

    private async Task ConnectAsync(ProxyProfile profile, int localPort)
    {
        var attempt = ++_attempt;
        SetState("Запуск…", busy: true);
        var executable = Path.Combine(AppContext.BaseDirectory, "sing-box.exe");
        _engine = await ProxyEngine.StartAsync(executable, profile, localPort, message =>
        {
            Dispatcher.InvokeAsync(() =>
            {
                if (!_closing && attempt == _attempt)
                    AddLog(message);
            });
        }, _shutdown.Token);
        SetState("Локальный прокси запущен");
        AddLog($"Прокси слушает {ProxyEngine.LocalHost}:{localPort}.");
        _ = ObserveExitAsync(_engine);
    }

    private async Task DisconnectAsync(bool switching = false)
    {
        if (_engine is not { } engine)
            return;

        SetState(switching ? "Смена профиля…" : "Остановка…", busy: true);
        ++_attempt;
        await engine.DisposeAsync();
        _engine = null;
        if (!switching)
        {
            SetState("Отключено");
            AddLog("Локальный прокси остановлен.");
        }
    }

    private async Task ObserveExitAsync(ProxyEngine engine)
    {
        var exitCode = await engine.ExitCode;
        if (_closing || _engine != engine || _busy)
            return;

        _engine = null;
        await engine.DisposeAsync();
        SetState("Прокси остановился", failed: true);
        AddLog($"sing-box завершился. Код {exitCode}.");
    }

    private void SetState(string status, bool busy = false, bool failed = false)
    {
        StatusText.Text = status;
        _busy = busy;
        var running = _engine is not null;
        var changeAllowed = _profilesReady && !busy && !_closing;
        var editAllowed = changeAllowed && !running;
        var hasProfile = SelectedProfile is not null;
        ProfileInput.IsEnabled = changeAllowed && _settings.Profiles.Count > 0;
        AddProfileButton.IsEnabled = LocalPortInput.IsEnabled = editAllowed;
        EditProfileButton.IsEnabled = DuplicateProfileButton.IsEnabled = DeleteProfileButton.IsEnabled = editAllowed && hasProfile;
        ConnectButton.IsEnabled = _trayConnect.Enabled = changeAllowed && (running || hasProfile);
        ConnectButton.Content = _trayConnect.Text = running ? "Отключить" : "Подключить";
        _tray.Text = $"Proxy Desk · {status}";
        _tray.Icon = failed ? _trayIcons.Error : running ? _trayIcons.Running : _trayIcons.Idle;
    }

    private void ShowLocalAddress(string port) =>
        LocalAddressText.Text = $"Локальный HTTP / SOCKS5 · {ProxyEngine.LocalHost}:{port}";

    private void AddLog(string message)
    {
        if (Log.Count == 100)
            Log.RemoveAt(0);

        var entry = $"{DateTime.Now:HH:mm:ss}  {message}";
        Log.Add(entry);
        LogList.ScrollIntoView(entry);
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left)
            DragMove();
    }

    private void Hide_Click(object sender, RoutedEventArgs e) => Hide();
    private void Exit_Click(object sender, RoutedEventArgs e) => Close();

    private void ShowFromTray()
    {
        if (_closing)
            return;

        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    protected override async void OnClosing(CancelEventArgs e)
    {
        if (_allowClose)
        {
            base.OnClosing(e);
            return;
        }

        e.Cancel = true;
        base.OnClosing(e);
        if (_closing)
            return;

        _closing = true;
        if (_engine is null && !_transition.IsCompleted)
            _shutdown.Cancel();
        HideButton.IsEnabled = false;
        SetState(StatusText.Text, busy: true);
        await Dispatcher.Yield();

        try
        {
            await _transition;
            await DisconnectAsync();
        }
        catch (Win32Exception)
        {
            AddLog("Windows не удалось остановить sing-box. Закройте его и повторите выход.");
            _closing = false;
            HideButton.IsEnabled = true;
            ShowFromTray();
            SetState("Ошибка остановки", failed: true);
            return;
        }

        _allowClose = true;
        Close();
    }

    protected override void OnClosed(EventArgs e)
    {
        _tray.Visible = false;
        _tray.ContextMenuStrip?.Dispose();
        _tray.Dispose();
        _trayIcons.Dispose();
        _shutdown.Dispose();
        base.OnClosed(e);
    }
}
