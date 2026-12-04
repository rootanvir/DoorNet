using DoorNet.Capture;
using DoorNet.Core.Scanning;
using Xunit;

namespace DoorNet.Core.Tests;

public sealed class DiscoveryScannerTests
{
    [Fact]
    public void WifiParser_BuildsOneRowPerBssid()
    {
        const string networks = """
            Interface name : WiFi
            There are 2 networks currently visible.

            SSID 1 : Home
                Network type            : Infrastructure
                Authentication          : WPA2-Personal
                Encryption              : CCMP
                BSSID 1                 : 48:22:54:f4:64:f6
                     Signal             : 5%
                     Radio type         : 802.11n
                     Channel            : 10

            SSID 2 :
                Network type            : Infrastructure
                Authentication          : Open
                Encryption              : None
                BSSID 1                 : AA:BB:CC:DD:EE:FF
                     Signal             : 70%
                     Radio type         : 802.11ac
                     Channel            : 149
            """;

        const string interfaces = """
                Name                   : WiFi
                State                  : connected
                SSID                   : Home
                BSSID                  : 48:22:54:f4:64:f6
                Signal                 : 5%
            """;

        var result = WifiScanner.Parse(networks, interfaces, TimeSpan.FromSeconds(1));

        Assert.Equal("WiFi", result.InterfaceName);
        Assert.Equal("connected", result.State);
        Assert.Equal("Home", result.ConnectedSsid);
        Assert.Null(result.Note);
        Assert.Equal(2, result.Networks.Count);

        var home = Assert.Single(result.Networks, network => network.Ssid == "Home");
        Assert.True(home.IsConnected);
        Assert.Equal(5, home.SignalPercent);
        Assert.Equal("2.4 GHz", home.Band);
        Assert.Equal("WPA2-Personal · CCMP", home.SecurityText);

        var hidden = Assert.Single(result.Networks, network => network.Ssid == "(hidden network)");
        Assert.False(hidden.IsConnected);
        Assert.Equal(70, hidden.SignalPercent);
        Assert.Equal("5 GHz", hidden.Band);
        Assert.Equal("Open", hidden.SecurityText);
    }

    [Fact]
    public void WifiParser_ExplainsAnEmptyScan()
    {
        var result = WifiScanner.Parse(
            "The Wireless AutoConfig Service (wlansvc) is not running.",
            "There is no wireless interface on the system.",
            TimeSpan.FromSeconds(1));

        Assert.Empty(result.Networks);
        Assert.NotNull(result.Note);
        Assert.Contains("WLAN", result.Note);
    }

    [Fact]
    public void BluetoothScanner_FormatsBleAddress()
    {
        Assert.Equal("AA:BB:CC:DD:EE:FF", BluetoothScanner.FormatAddress(0xAABBCCDDEEFF));
        Assert.Equal("00:00:00:00:00:01", BluetoothScanner.FormatAddress(1));
    }

    [Fact]
    public void BluetoothClassifier_ReadsCompanyIdsAndServiceAliases()
    {
        Assert.Equal("Apple", BluetoothClassifier.VendorFromCompanyId(0x004C));
        Assert.Equal("Samsung", BluetoothClassifier.VendorFromCompanyId(0x0075));
        Assert.Equal(string.Empty, BluetoothClassifier.VendorFromCompanyId(0xFFFF));

        Assert.Equal((ushort)0x180F, BluetoothClassifier.ShortId(
            Guid.Parse("0000180f-0000-1000-8000-00805f9b34fb")));
        Assert.Null(BluetoothClassifier.ShortId(Guid.Parse("12345678-1234-1234-1234-123456789abc")));

        Assert.Equal(
            ["Battery", "Device Information"],
            BluetoothClassifier.DescribeServices(
            [
                Guid.Parse("0000180f-0000-1000-8000-00805f9b34fb"),
                Guid.Parse("0000180a-0000-1000-8000-00805f9b34fb")
            ]));
    }

    [Theory]
    [InlineData("MX Master 3S", true, null, "Keyboard / mouse")]
    [InlineData("JBL Go 4", true, null, "Headphones / speaker")]
    [InlineData("Galaxy S24", true, null, "Phone")]
    [InlineData("", false, null, "Beacon / sensor")]
    [InlineData("", true, null, "BLE device")]
    [InlineData("", true, (ushort)0x03C1, "Keyboard / mouse")]
    [InlineData("", true, (ushort)0x0341, "Fitness sensor")]
    public void BluetoothClassifier_ClassifiesCommonDevices(
        string name,
        bool connectable,
        ushort? appearance,
        string expected)
    {
        Assert.Equal(expected, BluetoothClassifier.Classify(name, [], connectable, appearance));
    }

    [Fact]
    public void BluetoothClassifier_UsesGattServiceSignals()
    {
        var hid = new[] { Guid.Parse("00001812-0000-1000-8000-00805f9b34fb") };
        Assert.Equal("Keyboard / mouse", BluetoothClassifier.Classify("", hid, true));

        var audio = new[] { Guid.Parse("0000110b-0000-1000-8000-00805f9b34fb") };
        Assert.Equal("Headphones / speaker", BluetoothClassifier.Classify("", audio, true));
    }

    [Fact]
    public void UpnpParser_ReadsResponseHeaders()
    {
        const string response =
            "HTTP/1.1 200 OK\r\n" +
            "CACHE-CONTROL: max-age=120\r\n" +
            "ST: upnp:rootdevice\r\n" +
            "USN: uuid:abcd::upnp:rootdevice\r\n" +
            "LOCATION: http://192.168.1.1:80/desc.xml\r\n" +
            "SERVER: Linux/3.14 UPnP/1.0 TP-Link/1.0\r\n" +
            "\r\n";

        var parsed = UpnpScanner.ParseResponse(response, "192.168.1.1");

        Assert.NotNull(parsed);
        Assert.Equal("http://192.168.1.1:80/desc.xml", parsed.Location);
        Assert.Equal("upnp:rootdevice", parsed.SearchTarget);
        Assert.Equal("uuid:abcd::upnp:rootdevice", parsed.UniqueServiceName);
        Assert.Equal("192.168.1.1", parsed.Address);
        Assert.Contains("TP-Link", parsed.Server);
    }

    [Fact]
    public void UpnpParser_RejectsNonHttpPayloads()
    {
        Assert.Null(UpnpScanner.ParseResponse("NOTIFY * HTTP/1.1\r\nLOCATION: http://x/desc.xml\r\n", "192.168.1.1"));
        Assert.Null(UpnpScanner.ParseResponse("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n", "192.168.1.1"));
        Assert.Null(UpnpScanner.ParseResponse("HTTP/1.1 200 OK\r\nLOCATION: not a uri\r\n", "192.168.1.1"));
    }

    [Fact]
    public void WebsiteBlockerParser_NormalizesHostsAndDomainLists()
    {
        const string text = """
            # comment
            127.0.0.1 localhost
            0.0.0.0 Example.COM
            0.0.0.0 example.com
            0.0.0.0 www.example.org # inline
            *.wild.example.net
            plain.example.edu
            0.0.0.0 0.0.0.0
            ::1 localhost
            """;

        var domains = WebsiteBlocker.ParseDomains(text);

        Assert.Equal(
            ["example.com", "plain.example.edu", "wild.example.net", "www.example.org"],
            domains);
    }
}
