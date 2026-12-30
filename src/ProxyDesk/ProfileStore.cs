using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ProxyDesk;

internal sealed record SavedProfile(ProxyProfile Profile, string? ProtectedSecret)
{
    [JsonIgnore]
    public string Label => $"{Profile.Name} · {Profile.Protocol.ToString().ToUpperInvariant()}";
}

internal sealed record ProfileSettings(int Version, int LocalPort, Guid? SelectedId, List<SavedProfile> Profiles)
{
    public static ProfileSettings Empty() => new(1, ProxyEngine.DefaultLocalPort, null, []);
}

internal sealed class ProfileStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) }
    };

    private readonly string _path;
    private string? _lastRead;

    public ProfileStore(string? path = null)
    {
        _path = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ProxyDesk", "profiles.json");
    }

    public ProfileSettings Load()
    {
        try
        {
            _lastRead = ReadIfPresent();
            if (_lastRead is null) return ProfileSettings.Empty();

            var settings = JsonSerializer.Deserialize<ProfileSettings>(_lastRead, JsonOptions);
            if (settings is null || settings.Version != 1 || settings.LocalPort is < 1 or > 65535
                || settings.Profiles is null
                || settings.Profiles.Any(x => x?.Profile is not { Id: var id, Name: not null, Server: not null,
                    Username: not null, ServerName: not null, Flow: not null, Fingerprint: not null,
                    PublicKey: not null, ShortId: not null, Alpn: not null } || id == Guid.Empty)
                || settings.Profiles.Select(x => x.Profile.Id).Distinct().Count() != settings.Profiles.Count)
                throw new ProxyException("Файл профилей повреждён или имеет неподдерживаемый формат.");

            return settings;
        }
        catch (Exception error) when (error is JsonException or IOException or UnauthorizedAccessException)
        {
            throw new ProxyException("Не удалось прочитать файл профилей. Его содержимое сохранено.");
        }
    }

    public void Save(ProfileSettings settings)
    {
        var temp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            using var writeLock = new FileStream(_path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            if (!string.Equals(ReadIfPresent(), _lastRead, StringComparison.Ordinal))
                throw new ProxyException("Профили были изменены в другом экземпляре. Перезапустите Proxy Desk.");

            var content = JsonSerializer.Serialize(settings, JsonOptions);
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(Encoding.UTF8.GetBytes(content));
                file.Flush(flushToDisk: true);
            }
            File.Move(temp, _path, overwrite: true);
            _lastRead = content;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new ProxyException("Не удалось сохранить профили. Проверьте доступ к папке Proxy Desk.");
        }
        finally
        {
            try { File.Delete(temp); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    public static SavedProfile Protect(ProxyProfile profile)
    {
        if (profile.Secret.Length == 0) return new SavedProfile(profile, null);
        var plaintext = Encoding.UTF8.GetBytes(profile.Secret);
        try
        {
            var cipher = ProtectedData.Protect(plaintext, profile.Id.ToByteArray(), DataProtectionScope.CurrentUser);
            return new SavedProfile(profile with { Secret = "" }, Convert.ToBase64String(cipher));
        }
        catch (CryptographicException)
        {
            throw new ProxyException("Windows DPAPI не удалось защитить пароль или UUID. Профиль не сохранён.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static ProxyProfile Unlock(SavedProfile saved)
    {
        if (saved.ProtectedSecret is null) return saved.Profile;
        try
        {
            var plaintext = ProtectedData.Unprotect(Convert.FromBase64String(saved.ProtectedSecret),
                saved.Profile.Id.ToByteArray(), DataProtectionScope.CurrentUser);
            try { return saved.Profile with { Secret = Encoding.UTF8.GetString(plaintext) }; }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        catch (Exception error) when (error is CryptographicException or FormatException)
        {
            throw new ProxyException("Windows DPAPI не удалось открыть пароль или UUID. Введите его заново в профиле.");
        }
    }

    private string? ReadIfPresent()
    {
        try { return File.ReadAllText(_path, Encoding.UTF8); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }
}
