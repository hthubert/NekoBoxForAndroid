package moe.matsuri.nb4a.utils

import moe.matsuri.nb4a.SingBoxOptions.DNSServerOptions
import java.net.InetAddress

/**
 * Translate the DNS address strings kept in the app settings (`8.8.8.8`, `tcp://1.1.1.1`,
 * `https://dns.google/dns-query`, `tls://`, `quic://`, `dhcp://en0`, `local`, ...) into the
 * typed DNS server objects required since sing-box 1.12.
 *
 * The rules follow `DNSServerOptions.Upgrade` of sing-box 1.12, the last version which
 * accepted the legacy strings, so addresses written for older versions keep working.
 */
object DnsAddressParser {

    class ParseException(message: String) : Exception(message)

    private const val DEFAULT_HTTPS_PATH = "/dns-query"

    // ports left out of the generated object when they are the default of the type
    private val defaultPorts = mapOf(
        "udp" to 53,
        "tcp" to 53,
        "tls" to 853,
        "quic" to 853,
        "https" to 443,
        "h3" to 443,
    )

    // types whose server is a network address
    private val remoteTypes = setOf("udp", "tcp", "tls", "quic", "https", "h3")

    private val knownTypes = remoteTypes + setOf("local", "fakeip", "rcode", "dhcp")

    private val rcodes = mapOf(
        "success" to "NOERROR",
        "format_error" to "FORMERR",
        "server_failure" to "SERVFAIL",
        "name_error" to "NXDOMAIN",
        "not_implemented" to "NOTIMP",
        "refused" to "REFUSED",
    )

    /** A parsed address. [host] is only set for types whose server is a network address. */
    data class Server(
        val type: String,
        val host: String? = null,
        val port: Int = 0,
        val path: String? = null,
        val interfaceName: String? = null,
        val rcode: String? = null,
    ) {
        // whether the transport type has the dialer options (`detour`, `domain_resolver`, ...)
        val hasDialerOptions: Boolean
            get() = type in remoteTypes || type in setOf("local", "dhcp", "mdns")
    }

    fun parse(address: String): Server {
        if (address.isBlank()) throw ParseException("empty DNS server address")

        val (scheme, rest) = splitScheme(address)
        if (scheme == null) {
            // `local`, `fakeip`, or a plain server address
            return when (address) {
                "local", "fakeip" -> Server(address)
                else -> remote("udp", address, null, address)
            }
        }

        // scheme://host[:port]/path, like url.Parse
        val body = rest.removePrefix("//")
        val authorityEnd = body.indexOfFirst { it == '/' || it == '?' || it == '#' }
        val authority = (if (authorityEnd < 0) body else body.substring(0, authorityEnd))
            .substringAfterLast('@')
        val path = when {
            authorityEnd < 0 || body[authorityEnd] != '/' -> ""
            else -> body.substring(authorityEnd).substringBefore('?').substringBefore('#')
        }

        return when (scheme) {
            "local", "fakeip" -> Server(scheme)
            in remoteTypes -> remote(
                scheme,
                authority,
                path.takeIf { scheme == "https" && it.isNotEmpty() && it != DEFAULT_HTTPS_PATH },
                address,
            )
            "rcode" -> Server(
                scheme,
                rcode = rcodes[authority.substringBefore(':')]
                    ?: throw ParseException("unknown rcode: $authority"),
            )
            "dhcp" -> Server(
                scheme,
                interfaceName = authority.takeIf { it.isNotEmpty() && it != "auto" },
            )
            // transport types of newer cores are passed through for the core to judge
            else -> {
                val (host, port) = runCatching { hostPort(authority, address) }
                    .getOrElse { null to 0 }
                Server(scheme, host, port, path)
            }
        }
    }

    private fun remote(type: String, authority: String, path: String?, address: String): Server {
        val (host, port) = hostPort(authority, address)
        return Server(type, host, port, path)
    }

    /** Write [address] into [options], which is returned for chaining. */
    fun apply(options: DNSServerOptions, address: String): DNSServerOptions {
        val server = parse(address)
        options.type = when (server.type) {
            // rcode servers no longer exist; an empty hosts server answers NXDOMAIN for every name
            "rcode" -> "hosts"
            else -> server.type
        }
        options.server = server.host
        options.server_port = server.port.takeIf { it != 0 && it != defaultPorts[server.type] }
        options.path = server.path
        options.interface_ = server.interfaceName
        return options
    }

    /** Domain name a remote DNS server itself has to be resolved through, null for IP addresses. */
    fun serverHost(address: String): String? {
        val server = runCatching { parse(address) }.getOrNull() ?: return null
        return server.host?.takeUnless { isIpAddress(it) }
    }

    // `host:port`, `[v6]:port` or a bare address, like M.ParseSocksaddr

    private fun hostPort(value: String, address: String): Pair<String, Int> {
        val (host, port) = when {
            value.startsWith("[") -> {
                val end = value.indexOf(']')
                val rest = value.substring(end + 1)
                if (end < 0 || (rest.isNotEmpty() && !rest.startsWith(":"))) {
                    throw ParseException("invalid DNS server address: $address")
                }
                value.substring(1, end) to rest.removePrefix(":")
            }
            // a bare IPv6 address has no port
            value.count { it == ':' } != 1 -> value to ""
            else -> value.substringBefore(':') to value.substringAfter(':')
        }
        val number = if (port.isEmpty()) 0 else port.toIntOrNull()
            ?: throw ParseException("invalid DNS server port: $address")
        if (number !in 0..65535) throw ParseException("invalid DNS server port: $address")
        if (host.isEmpty() || (host.contains(':') && !isIpAddress(host))) {
            throw ParseException("invalid DNS server address: $address")
        }
        return host to number
    }

    // scheme of url.Parse: a letter followed by letters, digits, `+`, `-` and `.`
    // `dns.google:5353` looks like a scheme to url.Parse too, but is taken as a server address
    private fun splitScheme(address: String): Pair<String?, String> {
        val colon = address.indexOf(':')
        if (colon <= 0) return null to address
        val scheme = address.substring(0, colon)
        val rest = address.substring(colon + 1)
        val valid = scheme[0].isLetterAscii() && scheme.all {
            it.isLetterAscii() || it in '0'..'9' || it in "+-."
        }
        val isType = valid && (scheme.lowercase() in knownTypes || !rest.all { it in '0'..'9' })
        return if (isType) scheme.lowercase() to rest else null to address
    }

    private fun Char.isLetterAscii() = this in 'a'..'z' || this in 'A'..'Z'

    fun isIpAddress(host: String): Boolean {
        if (host.contains(':')) {
            // contains a colon, so no name lookup can happen
            return runCatching { InetAddress.getByName(host) }.isSuccess
        }
        return host.matches(Regex("\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}")) &&
            host.split('.').all { it.toInt() <= 255 }
    }
}
