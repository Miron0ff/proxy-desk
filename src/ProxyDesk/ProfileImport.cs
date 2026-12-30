using System;
using System.Linq;
using System.Text.Json;

namespace ProxyDesk;

internal static class ProfileImport
{
    public static ProxyProfile Parse(string source)
    {
        source = source.Trim();
        if (source.Length == 0) throw new ProxyException("Вставьте ссылку или JSON подключения.");
        if (source.StartsWith('{')) return FromJson(source);
        if (!Uri.TryCreate(source, UriKind.Absolute, out var uri))
            throw new ProxyException("Не удалось распознать ссылку.");
        if (uri.Scheme == "vless") return ProxyProfile.ImportVless(source);
        var protocol = uri.Scheme switch
        {
            "http" => ProxyProtocol.Http, "https" => ProxyProtocol.Https, "socks5" => ProxyProtocol.Socks5,
            _ => throw new ProxyException("Поддерживаются ссылки http, https, socks5 и vless.")
        };
        if (uri.AbsolutePath is not ("" or "/") || uri.Query.Length != 0)
            throw new ProxyException("У ссылки прокси должны быть только адрес, порт и данные входа.");
        var credentials = uri.UserInfo.Split(':', 2);
        var name = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        return new ProxyProfile(Guid.NewGuid(), name.Length > 0 ? name : uri.IdnHost, protocol, uri.IdnHost,
            uri.Port < 0 && protocol == ProxyProtocol.Socks5 ? 1080 : uri.Port,
            Uri.UnescapeDataString(credentials[0]), credentials.Length > 1 ? Uri.UnescapeDataString(credentials[1]) : "").Validate();
    }

    private static ProxyProfile FromJson(string source)
    {
        try
        {
            using var doc = JsonDocument.Parse(source);
            var p = doc.RootElement;
            if (p.TryGetProperty("outbounds", out _))
                throw new ProxyException("Вставьте один объект подключения из массива outbounds sing-box.");
            CheckFields(p, ["tag","type","server","server_port","username","password","uuid","version","network","tls","flow","transport","domain_resolver"]);
            if (Text(p,"domain_resolver") is not ("" or "system"))
                throw new ProxyException("Для domain_resolver поддерживается системный DNS.");
            var tls = Object(p, "tls");
            var reality = Object(tls, "reality");
            var utls = Object(tls, "utls");
            var transport = Object(p, "transport");
            CheckFields(transport, ["type"]);
            CheckFields(tls, ["enabled","server_name","insecure","alpn","reality","utls"]);
            CheckFields(reality, ["enabled","public_key","short_id"]);
            CheckFields(utls, ["enabled","fingerprint"]);
            if (tls.ValueKind == JsonValueKind.Object && !Flag(tls,"enabled") &&
                tls.EnumerateObject().Any(field => field.Name != "enabled"))
                throw new ProxyException("Для указанных настроек TLS требуется tls.enabled = true.");
            if (Flag(tls, "insecure")) throw new ProxyException("TLS с отключённой проверкой сертификата не поддерживается.");
            if (Text(transport,"type") is not ("" or "tcp" or "raw") || Text(p,"network") is not ("" or "tcp"))
                throw new ProxyException("Поддерживается транспорт TCP (raw).");
            var protocol = Text(p, "type") switch
            {
                "http" => Flag(tls,"enabled") ? ProxyProtocol.Https : ProxyProtocol.Http,
                "socks" when Text(p,"version") is "" or "5" => ProxyProtocol.Socks5,
                "vless" when Flag(tls,"enabled") => ProxyProtocol.Vless,
                "vless" => throw new ProxyException("Для VLESS задайте tls.enabled = true."),
                _ => throw new ProxyException("Укажите тип sing-box: http, socks (5) или vless.")
            };
            if (protocol == ProxyProtocol.Socks5 && tls.ValueKind != JsonValueKind.Undefined)
                throw new ProxyException("Параметр tls для SOCKS5 не поддерживается.");
            var host = Text(p,"server");
            var name = Text(p,"tag");
            if (!p.TryGetProperty("server_port", out var port) || !port.TryGetInt32(out var number))
                throw new ProxyException("Укажите числовой server_port.");
            var alpn = "";
            if (tls.ValueKind == JsonValueKind.Object && tls.TryGetProperty("alpn", out var a))
                alpn = a.ValueKind == JsonValueKind.String ? a.GetString()! : string.Join(",", a.EnumerateArray().Select(v => v.GetString()));
            if (protocol == ProxyProtocol.Https && (Text(tls,"server_name") is { Length: > 0 } sni && sni != host ||
                alpn.Length != 0 || Flag(reality,"enabled") || Flag(utls,"enabled")))
                throw new ProxyException("Для HTTPS поддерживается обычный TLS с именем сервера из поля server.");
            return new ProxyProfile(Guid.NewGuid(), name.Length == 0 ? host : name, protocol, host, number,
                Text(p,"username"), Text(p,protocol == ProxyProtocol.Vless ? "uuid" : "password"), Text(tls,"server_name"),
                Text(p,"flow"), Flag(reality,"enabled"), Flag(utls,"enabled") ? Text(utls,"fingerprint") : "",
                Text(reality,"public_key"), Text(reality,"short_id"), alpn).Validate();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException)
        {
            throw new ProxyException("Проверьте синтаксис JSON и типы значений в объекте sing-box.");
        }
    }

    private static void CheckFields(JsonElement obj, string[] allowed)
    {
        if (obj.ValueKind == JsonValueKind.Undefined) return;
        foreach (var field in obj.EnumerateObject())
            if (!allowed.Contains(field.Name))
                throw new ProxyException("В JSON есть неподдерживаемое поле. Используйте один outbound для TCP.");
    }
    private static JsonElement Object(JsonElement e, string key) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Object ? v :
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out _) ? throw new ProxyException($"Поле {key} должно быть объектом.") : default;
    private static string Text(JsonElement e, string key) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) ? v.GetString() ?? "" : "";
    private static bool Flag(JsonElement e, string key) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) && v.GetBoolean();
}
