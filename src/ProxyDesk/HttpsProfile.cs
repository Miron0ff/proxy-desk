using System;
using System.Globalization;
using System.Net;

namespace ProxyDesk;

internal sealed class HttpsProfile
{
    private HttpsProfile(string server, int port, string username, string password)
    {
        Server = server;
        Port = port;
        Username = username;
        Password = password;
    }

    public string Server { get; }
    public int Port { get; }
    public string Username { get; }
    public string Password { get; }

    public static HttpsProfile Parse(string host, string port, string username, string password)
    {
        var server = host.Trim();
        if (IPAddress.TryParse(server, out var address))
        {
            server = address.ToString();
        }
        else if (Uri.CheckHostName(server) == UriHostNameType.Dns)
        {
            try
            {
                server = new IdnMapping().GetAscii(server).TrimEnd('.');
            }
            catch (ArgumentException)
            {
                throw new ProxyException("Введите корректное имя сервера или IP-адрес без URL и порта.");
            }
        }
        else
        {
            throw new ProxyException("Введите имя сервера или IP-адрес без URL и порта.");
        }

        if (username.Contains(':') || (username.Length == 0 && password.Length != 0))
        {
            throw new ProxyException("Укажите логин без двоеточия или оставьте оба поля входа пустыми.");
        }

        return new HttpsProfile(server, ParsePort(port, "Порт сервера"), username, password);
    }

    public static int ParsePort(string port, string field)
    {
        if (int.TryParse(port.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            && number is >= 1 and <= 65535)
        {
            return number;
        }

        throw new ProxyException($"{field} должен быть от 1 до 65535.");
    }
}

internal sealed class ProxyException(string message) : Exception(message);
