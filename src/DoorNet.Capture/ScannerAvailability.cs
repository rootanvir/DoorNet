namespace DoorNet.Capture;

/// <summary>Whether a radio or location provider is available and switched on.</summary>
public sealed record ScannerAvailability(string State, bool IsOn, string Detail);
