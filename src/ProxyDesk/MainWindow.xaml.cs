using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace ProxyDesk;

public partial class MainWindow : Window
{
    private readonly CancellationTokenSource _shutdown = new();
    private readonly TrayIcons _trayIcons = new();
    private readonly Forms.NotifyIcon _tray;
    private readonly Forms.ToolStripMenuItem _trayConnect;
    private Task _transition = Task.CompletedTask;
    private ProxyEngine? _engine;
    private bool _closing;
    private bool _allowClose;
    private int _attempt;

    public ObservableCollection<string> Log { get; } = new();

    public MainWindow()
    {
        InitializeComponent();
        DataContext = this;
        LocalPortInput.Text = ProxyEngine.DefaultLocalPort.ToString();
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

        var attempt = ++_attempt;
        try
        {
            var profile = HttpsProfile.Parse(ServerInput.Text, PortInput.Text, UsernameInput.Text, PasswordInput.Password);
            var localPort = HttpsProfile.ParsePort(LocalPortInput.Text, "Локальный порт");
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
            AddLog($"Прокси слушает {ProxyEngine.LocalHost}:{localPort}. Проверьте запрос из тестового приложения.");
            _ = ObserveExitAsync(_engine);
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

    private async Task DisconnectAsync()
    {
        if (_engine is not { } engine)
            return;

        SetState("Остановка…", busy: true);
        ++_attempt;
        await engine.DisposeAsync();
        _engine = null;
        SetState("Отключено");
        AddLog("Локальный прокси остановлен.");
    }

    private async Task ObserveExitAsync(ProxyEngine engine)
    {
        var exitCode = await engine.ExitCode;
        if (_closing || _engine != engine || !ConnectButton.IsEnabled)
            return;

        _engine = null;
        await engine.DisposeAsync();
        SetState("Прокси остановился", failed: true);
        AddLog($"sing-box завершился. Код {exitCode}.");
    }

    private void SetState(string status, bool busy = false, bool failed = false)
    {
        StatusText.Text = status;
        var running = _engine is not null;
        ProfileFields.IsEnabled = CredentialFields.IsEnabled = LocalPortInput.IsEnabled = !running && !busy && !_closing;
        ConnectButton.IsEnabled = _trayConnect.Enabled = !busy && !_closing;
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
        ConnectButton.IsEnabled = _trayConnect.Enabled = HideButton.IsEnabled = false;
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
