using System.Net;
using System.Net.Sockets;

namespace SecKey.Core.Services;

public static class PublicIpAddress
{
    private static readonly IPNetwork[] NonPublicV4 =
    [
        IPNetwork.Parse("0.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("100.64.0.0/10"), IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.0.0.0/24"), IPNetwork.Parse("192.0.2.0/24"),
        IPNetwork.Parse("192.88.99.0/24"), IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("198.18.0.0/15"), IPNetwork.Parse("198.51.100.0/24"),
        IPNetwork.Parse("203.0.113.0/24"), IPNetwork.Parse("224.0.0.0/4"),
        IPNetwork.Parse("240.0.0.0/4")
    ];

    private static readonly IPNetwork GlobalV6 = IPNetwork.Parse("2000::/3");
    private static readonly IPNetwork[] NonPublicV6 =
    [
        IPNetwork.Parse("2001::/23"), IPNetwork.Parse("2001:db8::/32"),
        IPNetwork.Parse("2002::/16"), IPNetwork.Parse("3fff::/20")
    ];
    private static readonly IPNetwork[] PublicV6Exceptions =
    [
        IPNetwork.Parse("2001:1::1/128"), IPNetwork.Parse("2001:1::2/128"),
        IPNetwork.Parse("2001:1::3/128"), IPNetwork.Parse("2001:3::/32"),
        IPNetwork.Parse("2001:4:112::/48"), IPNetwork.Parse("2001:20::/28"),
        IPNetwork.Parse("2001:30::/28")
    ];

    public static bool IsPublic(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();
            if (bytes[0] == 192 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] is 9 or 10)
                return true;
            return !NonPublicV4.Any(network => network.Contains(address));
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6
            && !address.IsIPv4MappedToIPv6
            && address.ScopeId == 0
            && GlobalV6.Contains(address)
            && (!NonPublicV6.Any(network => network.Contains(address))
                || PublicV6Exceptions.Any(network => network.Contains(address)));
    }
}
