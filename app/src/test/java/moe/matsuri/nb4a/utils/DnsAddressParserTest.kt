package moe.matsuri.nb4a.utils

import com.google.gson.GsonBuilder
import com.google.gson.ToNumberPolicy
import moe.matsuri.nb4a.SingBoxOptions
import moe.matsuri.nb4a.utils.DnsAddressParser.ParseException
import moe.matsuri.nb4a.utils.DnsAddressParser.Server
import moe.matsuri.nb4a.utils.DnsAddressParser.apply
import moe.matsuri.nb4a.utils.DnsAddressParser.parse
import moe.matsuri.nb4a.utils.DnsAddressParser.serverHost
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DnsAddressParserTest {

    private val gson = GsonBuilder()
        .setObjectToNumberStrategy(ToNumberPolicy.LONG_OR_DOUBLE)
        .create()

    private fun assertRejected(address: String) {
        try {
            parse(address)
            fail("expected rejection: $address")
        } catch (_: ParseException) {
        }
    }

    private fun json(address: String): Map<String, Any?> {
        val options = apply(SingBoxOptions.DNSServerOptions(), address)
        options.tag = "test"
        @Suppress("UNCHECKED_CAST")
        return gson.fromJson(gson.toJson(options), Map::class.java) as Map<String, Any?>
    }

    @Test
    fun plainAddressIsUdp() {
        assertEquals(Server("udp", "8.8.8.8"), parse("8.8.8.8"))
        assertEquals(Server("udp", "8.8.8.8", 53), parse("8.8.8.8:53"))
        assertEquals(Server("udp", "1.1.1.1", 5353), parse("1.1.1.1:5353"))
        // a name with a port looks like a scheme to an URL parser, but is an address here
        assertEquals(Server("udp", "dns.google", 5353), parse("dns.google:5353"))
        assertEquals(
            mapOf("type" to "udp", "tag" to "test", "server" to "8.8.8.8"),
            json("8.8.8.8:53")
        )
        assertEquals(
            mapOf("type" to "udp", "tag" to "test", "server" to "1.1.1.1", "server_port" to 5353L),
            json("1.1.1.1:5353")
        )
    }

    @Test
    fun remoteSchemes() {
        assertEquals(Server("tcp", "1.1.1.1"), parse("tcp://1.1.1.1"))
        assertEquals(Server("tcp", "1.1.1.1", 53), parse("tcp://1.1.1.1:53"))
        assertEquals(Server("tcp", "1.1.1.1", 5353), parse("tcp://1.1.1.1:5353"))
        assertEquals(Server("tls", "dns.google"), parse("tls://dns.google"))
        assertEquals(Server("tls", "1.1.1.1", 853), parse("tls://1.1.1.1:853"))
        assertEquals(Server("tls", "1.1.1.1", 8530), parse("tls://1.1.1.1:8530"))
        assertEquals(Server("quic", "dns.adguard.com", 853), parse("quic://dns.adguard.com:853"))
        assertEquals(Server("quic", "dns.adguard.com", 784), parse("quic://dns.adguard.com:784"))
        assertEquals(Server("https", "dns.google", 8443), parse("https://dns.google:8443/dns-query"))
        assertEquals(Server("h3", "dns.google"), parse("h3://dns.google/dns-query"))
        // the scheme is case insensitive
        assertEquals(Server("https", "DNS.Google"), parse("HTTPS://DNS.Google/dns-query"))
    }

    @Test
    fun httpsPath() {
        // /dns-query is the default and is left out
        assertEquals(Server("https", "dns.google"), parse("https://dns.google/dns-query"))
        assertEquals(Server("https", "dns.google"), parse("https://dns.google"))
        assertEquals(Server("https", "223.5.5.5", path = "/abc"), parse("https://223.5.5.5/abc"))
        assertEquals(Server("https", "dns.google", path = "/"), parse("https://dns.google/"))
        assertEquals(Server("https", "dns.google"), parse("https://dns.google/dns-query?x=1#y"))
        assertEquals(
            mapOf("type" to "https", "tag" to "test", "server" to "dns.google"),
            json("https://dns.google/dns-query")
        )
        // 443 is the default port
        assertEquals(
            mapOf(
                "type" to "https", "tag" to "test",
                "server" to "223.5.5.5", "path" to "/abc",
            ),
            json("https://223.5.5.5:443/abc")
        )
    }

    @Test
    fun ipv6Addresses() {
        assertEquals(Server("udp", "2606:4700:4700::1111"), parse("2606:4700:4700::1111"))
        assertEquals(Server("udp", "2606:4700:4700::1111", 53), parse("[2606:4700:4700::1111]:53"))
        assertEquals(Server("udp", "2606:4700:4700::1111", 5353), parse("[2606:4700:4700::1111]:5353"))
        assertEquals(Server("tls", "2606:4700:4700::1111", 853), parse("tls://[2606:4700:4700::1111]:853"))
        assertEquals(
            Server("https", "2606:4700:4700::1111"),
            parse("https://[2606:4700:4700::1111]/dns-query")
        )
    }

    @Test
    fun localAndSpecialTypes() {
        assertEquals(Server("local"), parse("local"))
        assertEquals(Server("fakeip"), parse("fakeip"))
        assertEquals(Server("dhcp"), parse("dhcp://"))
        assertEquals(Server("dhcp"), parse("dhcp://auto"))
        assertEquals(Server("dhcp", interfaceName = "en0"), parse("dhcp://en0"))
        assertEquals(Server("rcode", rcode = "NOERROR"), parse("rcode://success"))
        assertEquals(Server("rcode", rcode = "NXDOMAIN"), parse("rcode://name_error"))
        assertEquals(mapOf("type" to "local", "tag" to "test"), json("local"))
        assertEquals(
            mapOf("type" to "dhcp", "tag" to "test", "interface" to "en0"),
            json("dhcp://en0")
        )
        // rcode servers are gone, an empty hosts server blocks every name
        assertEquals(mapOf("type" to "hosts", "tag" to "test"), json("rcode://success"))
        assertTrue(parse("8.8.8.8").hasDialerOptions)
        assertTrue(parse("local").hasDialerOptions)
        assertFalse(parse("fakeip").hasDialerOptions)
        assertFalse(parse("rcode://success").hasDialerOptions)
    }

    @Test
    fun rejectedAddresses() {
        for (address in listOf(
            "", "  ", "udp://", "tls://", "tcp:///", "rcode://bogus", "1.1.1.1:abc",
            "1.1.1.1:70000", "[2606:4700::1", "udp://a:b:c",
        )) {
            assertRejected(address)
        }
    }

    @Test
    fun serverHostsToResolve() {
        assertEquals("dns.google", serverHost("https://dns.google/dns-query"))
        assertEquals("dns.google", serverHost("tcp://dns.google"))
        assertNull(serverHost("https://8.8.8.8/dns-query"))
        assertNull(serverHost("8.8.8.8"))
        assertNull(serverHost("[2606:4700:4700::1111]:53"))
        assertNull(serverHost("tls://[2606:4700:4700::1111]"))
        assertNull(serverHost("local"))
        assertNull(serverHost("udp://"))
    }
}
