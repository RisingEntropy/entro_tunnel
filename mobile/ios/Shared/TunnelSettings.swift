import NetworkExtension

/// What the core negotiated, in the form the OS wants it.
enum TunnelSettings {
    static func make(_ config: NetworkConfig) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: config.remoteAddress)
        settings.mtu = NSNumber(value: config.mtu)

        let ipv4 = NEIPv4Settings(addresses: [config.ipv4.address], subnetMasks: [config.ipv4.netmask])
        ipv4.includedRoutes = config.included4.map(route)
        ipv4.excludedRoutes = config.excluded4.map(route)
        settings.ipv4Settings = ipv4

        if let address = config.ipv6 {
            // iOS ignores an interface prefix longer than /120.
            let ipv6 = NEIPv6Settings(addresses: [address.address],
                                      networkPrefixLengths: [NSNumber(value: min(address.prefixLen, 120))])
            ipv6.includedRoutes = config.included6.map(route)
            ipv6.excludedRoutes = config.excluded6.map(route)
            settings.ipv6Settings = ipv6
        }

        if !config.dns.isEmpty {
            let dns = NEDNSSettings(servers: config.dns)
            // The empty domain matches every query; without it iOS may keep
            // asking the resolver of the physical network.
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }
        return settings
    }

    private static func route(_ r: NetworkConfig.Route4) -> NEIPv4Route {
        r.prefixLen == 0 ? .default() : NEIPv4Route(destinationAddress: r.address, subnetMask: r.netmask)
    }

    private static func route(_ r: NetworkConfig.Route6) -> NEIPv6Route {
        r.prefixLen == 0 ? .default()
            : NEIPv6Route(destinationAddress: r.address, networkPrefixLength: NSNumber(value: r.prefixLen))
    }
}
