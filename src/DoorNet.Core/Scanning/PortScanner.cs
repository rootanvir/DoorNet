using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace DoorNet.Core.Scanning;

/// <summary>Progress for a running targeted port scan.</summary>
public sealed record PortScanProgress(int Completed, int Total, int Open);

/// <summary>One TCP port that accepted a connection.</summary>
public sealed record OpenPort(int Port, string Service, long LatencyMs);

/// <summary>The outcome of one targeted scan. Closed and filtered ports are counted only.</summary>
public sealed record PortScanResult(
    string Host,
    string Address,
    IReadOnlyList<OpenPort> OpenPorts,
    int Scanned,
    int Closed,
    int Filtered,
    TimeSpan Duration);

/// <summary>
/// TCP connect scan for one host. Bounded parallelism keeps a large range quick without
/// opening thousands of sockets at once; a short timeout separates closed from filtered.
/// </summary>
public sealed class PortScanner
{
    public const int DefaultTimeoutMs = 800;
    public const int DefaultParallelism = 128;

    private readonly int _timeoutMs;
    private readonly int _parallelism;

    public PortScanner(int timeoutMs = DefaultTimeoutMs, int parallelism = DefaultParallelism)
    {
        _timeoutMs = timeoutMs > 0
            ? timeoutMs
            : throw new ArgumentOutOfRangeException(nameof(timeoutMs));
        _parallelism = parallelism > 0
            ? parallelism
            : throw new ArgumentOutOfRangeException(nameof(parallelism));
    }

    public async Task<PortScanResult> ScanAsync(
        string host,
        IReadOnlyList<int> ports,
        IProgress<PortScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(host))
            throw new ArgumentException("A host name or address is required.", nameof(host));

        var targets = ports
            .Where(port => port is >= PortSpec.MinPort and <= PortSpec.MaxPort)
            .Distinct()
            .Order()
            .ToArray();

        if (targets.Length == 0)
            throw new ArgumentException("At least one port is required.", nameof(ports));

        var stopwatch = Stopwatch.StartNew();
        var address = await ResolveAsync(host.Trim(), cancellationToken).ConfigureAwait(false);

        progress?.Report(new PortScanProgress(0, targets.Length, 0));

        var open = new ConcurrentBag<OpenPort>();
        var completed = 0;
        var openCount = 0;
        var closedCount = 0;
        var filteredCount = 0;

        await Parallel.ForEachAsync(
            targets,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = _parallelism,
                CancellationToken = cancellationToken
            },
            async (port, token) =>
            {
                var probe = await ProbeAsync(address, port, token).ConfigureAwait(false);

                switch (probe.State)
                {
                    case PortState.Open:
                        open.Add(new OpenPort(port, ServiceNames.For(port), probe.LatencyMs));
                        Interlocked.Increment(ref openCount);
                        break;
                    case PortState.Closed:
                        Interlocked.Increment(ref closedCount);
                        break;
                    default:
                        Interlocked.Increment(ref filteredCount);
                        break;
                }

                var done = Interlocked.Increment(ref completed);
                if (done % 16 == 0 || done == targets.Length)
                {
                    progress?.Report(new PortScanProgress(
                        done,
                        targets.Length,
                        Volatile.Read(ref openCount)));
                }
            }).ConfigureAwait(false);

        stopwatch.Stop();

        return new PortScanResult(
            host.Trim(),
            address.ToString(),
            open.OrderBy(result => result.Port).ToArray(),
            targets.Length,
            Volatile.Read(ref closedCount),
            Volatile.Read(ref filteredCount),
            stopwatch.Elapsed);
    }

    private async Task<ProbeOutcome> ProbeAsync(
        IPAddress address,
        int port,
        CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();

        using var client = new TcpClient(address.AddressFamily);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeoutMs);

        try
        {
            await client.ConnectAsync(address, port, timeout.Token).ConfigureAwait(false);
            return new ProbeOutcome(PortState.Open, stopwatch.ElapsedMilliseconds);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Our own timeout fired: nothing listened and nothing refused, so it is filtered.
            return new ProbeOutcome(PortState.Filtered, stopwatch.ElapsedMilliseconds);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is
            SocketError.ConnectionRefused or SocketError.ConnectionReset)
        {
            return new ProbeOutcome(PortState.Closed, stopwatch.ElapsedMilliseconds);
        }
        catch (SocketException)
        {
            return new ProbeOutcome(PortState.Filtered, stopwatch.ElapsedMilliseconds);
        }
    }

    private static async Task<IPAddress> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        var candidate = host;
        if (candidate.StartsWith('[') && candidate.EndsWith(']'))
            candidate = candidate[1..^1];

        if (IPAddress.TryParse(candidate, out var literal))
            return literal;

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(candidate, cancellationToken)
                .ConfigureAwait(false);

            return addresses.FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork)
                   ?? addresses.FirstOrDefault()
                   ?? throw new InvalidOperationException($"Could not resolve {host}.");
        }
        catch (SocketException ex)
        {
            throw new InvalidOperationException($"Could not resolve {host}.", ex);
        }
    }

    private enum PortState
    {
        Open,
        Closed,
        Filtered
    }

    private sealed record ProbeOutcome(PortState State, long LatencyMs);
}
