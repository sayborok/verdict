using System.Text.Json;
using Verdict.Server.Models;

namespace Verdict.Server.Storage;

public interface IBanRepository
{
    Task<IReadOnlyList<BanEntity>> GetAllAsync(CancellationToken ct = default);
    Task<BanEntity?> GetByIdAsync(Guid banId, CancellationToken ct = default);
    Task UpsertAsync(BanEntity ban, CancellationToken ct = default);
}

public sealed class InMemoryBanRepository : IBanRepository
{
    private readonly Dictionary<Guid, BanEntity> _bans = new();
    private readonly Lock _lock = new();

    public Task<IReadOnlyList<BanEntity>> GetAllAsync(CancellationToken ct = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<BanEntity>>(_bans.Values.ToList());
        }
    }

    public Task<BanEntity?> GetByIdAsync(Guid banId, CancellationToken ct = default)
    {
        lock (_lock)
        {
            _bans.TryGetValue(banId, out var ban);
            return Task.FromResult(ban);
        }
    }

    public Task UpsertAsync(BanEntity ban, CancellationToken ct = default)
    {
        lock (_lock)
        {
            _bans[ban.BanId] = ban;
        }

        return Task.CompletedTask;
    }
}

/// <summary>
/// Thread-safe, atomic JSON file repository for zero-configuration local deployment.
/// Can be swapped with PostgreSQL/EF Core via IBanRepository.
/// </summary>
public sealed class JsonFileBanRepository : IBanRepository
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _filePath;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private Dictionary<Guid, BanEntity>? _cache;

    public JsonFileBanRepository(string filePath)
    {
        _filePath = filePath;
    }

    public async Task<IReadOnlyList<BanEntity>> GetAllAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var store = await LoadUnsafeAsync(ct);
            return store.Values.ToList();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<BanEntity?> GetByIdAsync(Guid banId, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var store = await LoadUnsafeAsync(ct);
            store.TryGetValue(banId, out var entity);
            return entity;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task UpsertAsync(BanEntity ban, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var store = await LoadUnsafeAsync(ct);
            store[ban.BanId] = ban;
            await PersistUnsafeAsync(store, ct);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<Dictionary<Guid, BanEntity>> LoadUnsafeAsync(CancellationToken ct)
    {
        if (_cache is not null)
        {
            return _cache;
        }

        if (!File.Exists(_filePath))
        {
            _cache = new Dictionary<Guid, BanEntity>();
            return _cache;
        }

        await using var stream = File.OpenRead(_filePath);
        var items = await JsonSerializer.DeserializeAsync<List<BanEntity>>(stream, JsonOptions, ct) ?? [];
        _cache = items.ToDictionary(b => b.BanId);
        return _cache;
    }

    private async Task PersistUnsafeAsync(Dictionary<Guid, BanEntity> store, CancellationToken ct)
    {
        var directory = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempPath = $"{_filePath}.tmp";
        await using (var stream = File.Create(tempPath))
        {
            await JsonSerializer.SerializeAsync(stream, store.Values.ToList(), JsonOptions, ct);
        }

        File.Move(tempPath, _filePath, overwrite: true);
    }
}
