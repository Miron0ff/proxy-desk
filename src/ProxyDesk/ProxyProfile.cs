using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Serialization;

namespace ProxyDesk;

internal enum ProxyProtocol { Http, Https, Socks5, Vless }

internal sealed record ProxyProfile(
    Guid Id, string Name, ProxyProtocol Protocol, string Server, int Port,
    string Username = "", [property: JsonIgnore] string Secret = "", string ServerName = "",
    string Flow = "", bool Reality = false, string Fingerprint = "", string PublicKey = "", string ShortId = "",
    string Alpn = "")
{
    public override string ToString() => Name;

    public ProxyProfile Validate()
    {
        var name = Name.Trim();
        if (name.Length is < 1 or > 100)
            throw new ProxyException("Введите название профиля длиной до 100 символов.");
        if (Id == Guid.Empty || !Enum.IsDefined(Protocol) || Port is < 1 or > 65535)
            throw new ProxyException("Проверьте протокол и порт сервера.");

        var server = NormalizeHost(Server);
        if (Protocol != ProxyProtocol.Vless)
        {
            if ((Username.Length == 0 && Secret.Length != 0) ||
                (Protocol != ProxyProtocol.Socks5 && Username.Contains(':')))
                throw new ProxyException("Проверьте логин или оставьте оба поля входа пустыми.");
            if (Protocol == ProxyProtocol.Socks5 &&
                (Encoding.UTF8.GetByteCount(Username) > 255 || Encoding.UTF8.GetByteCount(Secret) > 255))
                throw new ProxyException("Логин и пароль SOCKS5 должны занимать до 255 байт каждый.");

            return new ProxyProfile(Id, name, Protocol, server, Port, Username, Secret);
        }

        if (!Guid.TryParse(Secret.Trim(), out var uuid) || uuid == Guid.Empty)
            throw new ProxyException("Введите действительный UUID для VLESS.");
        if (Flow is not ("" or "xtls-rprx-vision"))
            throw new ProxyException("VLESS поддерживает пустой flow или xtls-rprx-vision.");

        var sni = ServerName.Trim();
        if (sni.Length > 0) sni = NormalizeHost(sni);
        var fingerprint = Fingerprint.Trim().ToLowerInvariant();
        var key = PublicKey.Trim();
        var shortId = ShortId.Trim();
        if (Reality)
        {
            if (sni.Length == 0 || Uri.CheckHostName(sni) != UriHostNameType.Dns)
                throw new ProxyException("Для REALITY укажите доменное имя SNI.");
            if (!IsRealityKey(key))
                throw new ProxyException("Введите публичный ключ REALITY в формате Base64URL.");
            if (shortId.Length > 16 || shortId.Length % 2 != 0 || !IsHex(shortId))
                throw new ProxyException("Short ID должен содержать от 0 до 16 шестнадцатеричных символов, попарно.");
            if (fingerprint.Length == 0) fingerprint = "chrome";
        }

        return this with
        {
            Name = name, Server = server, Username = "", Secret = uuid.ToString(), ServerName = sni,
            Fingerprint = fingerprint, PublicKey = Reality ? key : "", ShortId = Reality ? shortId : "",
            Alpn = string.Join(",", Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        };
    }

    public static ProxyProfile ImportVless(string link)
    {
        if (!Uri.TryCreate(link.Trim(), UriKind.Absolute, out var uri)
            || uri.Scheme != "vless" || uri.Port is < 1 or > 65535
            || uri.AbsolutePath is not ("" or "/"))
            throw new ProxyException("Введите ссылку VLESS с адресом сервера и портом.");

        var parameters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = item.Split('=', 2);
            if (!parameters.TryAdd(Decode(pair[0]), pair.Length == 2 ? Decode(pair[1]) : ""))
                throw new ProxyException("В ссылке VLESS один из параметров указан дважды.");
        }

        string Get(string name) => parameters.GetValueOrDefault(name, "");
        string Mode(string key) => Get(key).Trim().ToLowerInvariant();
        string Alias(string key, string alternate) => Get(key).Length > 0 ? Get(key) : Get(alternate);
        if (Mode("type") is not ("" or "tcp" or "raw"))
            throw new ProxyException("Параметр type задаёт другой транспорт. Для этого профиля нужен TCP или raw.");
        if (Mode("headerType") is not ("" or "none"))
            throw new ProxyException("Поддерживается TCP без маскировки заголовка: headerType=none.");
        if (Mode("security") is not ("tls" or "reality"))
            throw new ProxyException("Укажите security=tls или security=reality.");
        if (Mode("encryption") is not ("" or "none"))
            throw new ProxyException("Поддерживается только encryption=none внутри TLS или REALITY.");
        foreach (var key in new[] { "allowInsecure", "insecure" })
            if (Mode(key) is not ("" or "0" or "false"))
                throw new ProxyException($"Параметр {key} отключает проверку сертификата.");
        foreach (var key in new[] { "ech", "pqv" })
            if (Get(key).Length != 0) throw new ProxyException($"Параметр {key} пока не поддерживается.");
        // Plain TCP with headerType=none has no HTTP host or path. Some exporters
        // still include these fields. spx is an optional Xray spider path, not a transport.

        var name = Decode(uri.Fragment.TrimStart('#'));
        return new ProxyProfile(Guid.NewGuid(), string.IsNullOrWhiteSpace(name) ? "VLESS" : name,
            ProxyProtocol.Vless, uri.IdnHost, uri.Port, Secret: Decode(uri.UserInfo), ServerName: Alias("sni", "serverName"),
            Flow: Mode("flow"), Reality: Mode("security") == "reality", Fingerprint: Alias("fp", "fingerprint"),
            PublicKey: Alias("pbk", "publicKey"), ShortId: Alias("sid", "shortId"), Alpn: Get("alpn")).Validate();
    }

    private static string Decode(string value) => Uri.UnescapeDataString(value);

    public static int ParsePort(string port, string field)
    {
        if (int.TryParse(port.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            && number is >= 1 and <= 65535)
            return number;
        throw new ProxyException($"{field} должен быть от 1 до 65535.");
    }

    private static string NormalizeHost(string value)
    {
        var host = value.Trim();
        if (IPAddress.TryParse(host, out var address)) return address.ToString();
        if (Uri.CheckHostName(host) == UriHostNameType.Dns)
        {
            try { return new IdnMapping().GetAscii(host).TrimEnd('.'); }
            catch (ArgumentException) { }
        }
        throw new ProxyException("Укажите имя сервера или IP-адрес без URL и порта.");
    }

    private static bool IsRealityKey(string key)
    {
        if (key.Length != 43) return false;
        foreach (var character in key)
            if (!char.IsAsciiLetterOrDigit(character) && character != '-' && character != '_') return false;
        return true;
    }

    private static bool IsHex(string value)
    {
        foreach (var character in value)
            if (!Uri.IsHexDigit(character)) return false;
        return true;
    }
}

internal sealed class ProxyException(string message) : Exception(message);
