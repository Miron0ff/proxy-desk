using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyDesk;

internal sealed class ProxyEngine : IAsyncDisposable
{
    public const string LocalHost = "127.0.0.1";
    public const int DefaultLocalPort = 10808;

    private readonly Process _process;
    public Task<int> ExitCode { get; }

    private ProxyEngine(Process process)
    {
        _process = process;
        ExitCode = WaitForExitAsync(process);
    }

    public static async Task<ProxyEngine> StartAsync(
        string executable, HttpsProfile profile, int localPort, Action<string> report, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!File.Exists(executable))
        {
            throw new ProxyException("Файл sing-box.exe не найден рядом с ProxyDesk.exe.");
        }

        EnsurePortAvailable(localPort);
        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(executable))!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false)
        };
        foreach (var argument in new[] { "run", "--disable-color", "-c", "stdin" })
        {
            startInfo.ArgumentList.Add(argument);
        }

        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var startError = new TaskCompletionSource<string>();
        var reported = new ConcurrentDictionary<string, byte>();
        var process = new Process { StartInfo = startInfo };

        void ReadOutput(object sender, DataReceivedEventArgs eventArgs)
        {
            if (eventArgs.Data is not { } line)
            {
                return;
            }

            if (line.Contains("sing-box started", StringComparison.OrdinalIgnoreCase))
            {
                ready.TrySetResult();
                return;
            }

            if (!line.Contains("ERROR", StringComparison.Ordinal) && !line.Contains("FATAL", StringComparison.Ordinal))
            {
                return;
            }

            var message = DescribeError(line, localPort);
            if (!ready.Task.IsCompleted)
            {
                startError.TrySetResult(message);
            }
            else if (reported.TryAdd(message, 0))
            {
                report(message);
            }
        }

        process.OutputDataReceived += ReadOutput;
        process.ErrorDataReceived += ReadOutput;
        try
        {
            process.Start();
        }
        catch (Win32Exception)
        {
            process.Dispose();
            throw new ProxyException("Windows не удалось запустить sing-box.exe. Проверьте, что сборка распакована целиком.");
        }

        var engine = new ProxyEngine(process);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));

        try
        {
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            await JsonSerializer.SerializeAsync(process.StandardInput.BaseStream, CreateConfiguration(profile, localPort),
                cancellationToken: timeout.Token).ConfigureAwait(false);
            process.StandardInput.Close();

            await Task.WhenAny(ready.Task, engine.ExitCode).WaitAsync(timeout.Token).ConfigureAwait(false);
            if (!ready.Task.IsCompleted || process.HasExited)
            {
                var exitCode = await engine.ExitCode.ConfigureAwait(false);
                throw new ProxyException(startError.Task.IsCompletedSuccessfully
                    ? startError.Task.Result
                    : $"sing-box завершился при запуске. Код {exitCode}.");
            }

            cancellationToken.ThrowIfCancellationRequested();
            return engine;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            await engine.DisposeAsync().ConfigureAwait(false);
            throw new ProxyException("sing-box не запустился за 10 секунд.");
        }
        catch (IOException)
        {
            await engine.DisposeAsync().ConfigureAwait(false);
            throw new ProxyException(startError.Task.IsCompletedSuccessfully
                ? startError.Task.Result
                : "sing-box завершился при передаче профиля.");
        }
        catch
        {
            await engine.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal static object CreateConfiguration(HttpsProfile profile, int localPort) => new
    {
        log = new { level = "info" },
        dns = new { servers = new[] { new { type = "local", tag = "system" } } },
        inbounds = new[]
        {
            new { type = "mixed", tag = "local-proxy", listen = LocalHost, listen_port = localPort, set_system_proxy = false }
        },
        outbounds = new[]
        {
            new
            {
                type = "http",
                tag = "https-proxy",
                server = profile.Server,
                server_port = profile.Port,
                username = profile.Username,
                password = profile.Password,
                domain_resolver = "system",
                tls = new { enabled = true, insecure = false, server_name = profile.Server }
            }
        },
        route = new { final = "https-proxy" }
    };

    public async ValueTask DisposeAsync()
    {
        if (!_process.HasExited)
        {
            try
            {
                _process.Kill();
            }
            catch (InvalidOperationException) when (_process.HasExited)
            {
            }
        }

        await ExitCode.ConfigureAwait(false);
        _process.Dispose();
    }

    private static async Task<int> WaitForExitAsync(Process process)
    {
        await process.WaitForExitAsync().ConfigureAwait(false);
        return process.ExitCode;
    }

    private static void EnsurePortAvailable(int localPort)
    {
        var listener = new TcpListener(IPAddress.Loopback, localPort) { ExclusiveAddressUse = true };
        try
        {
            listener.Start();
        }
        catch (SocketException)
        {
            throw new ProxyException($"Локальный порт {localPort} занят или недоступен.");
        }
        finally
        {
            listener.Stop();
        }
    }

    private static string DescribeError(string line, int localPort)
    {
        // Only allow fixed messages into the UI. Raw engine logs may contain user data.
        if (Contains(line, "bind") || Contains(line, "address already in use"))
            return $"Локальный порт {localPort} занят или недоступен.";
        if (Contains(line, "407") || Contains(line, "Proxy Authentication Required"))
            return "HTTPS-прокси отклонил авторизацию. Проверьте логин и пароль.";
        if (Contains(line, "certificate") || Contains(line, "tls:"))
            return "Не удалось проверить TLS-соединение с HTTPS-прокси. Проверьте адрес и сертификат сервера.";
        if (Contains(line, "timeout") || Contains(line, "deadline exceeded"))
            return "Истекло время ожидания ответа от HTTPS-прокси.";
        if (Contains(line, "no such host") || Contains(line, "lookup"))
            return "Не удалось определить адрес HTTPS-прокси.";
        if (Contains(line, "connect") || Contains(line, "refused"))
            return "Не удалось установить соединение через HTTPS-прокси.";

        return "sing-box сообщил об ошибке. Проверьте профиль и доступность HTTPS-прокси.";
    }

    private static bool Contains(string text, string value) =>
        text.Contains(value, StringComparison.OrdinalIgnoreCase);
}
