package com.example.cepkalkan

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Split-route DNS filter. Only DNS packets addressed to the virtual DNS IP are
 * routed through this service; app payload traffic is not generally tunneled.
 */
class LocalDnsFilterVpnService : VpnService() {
    @Volatile private var running = false
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var packetThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopFilter()
            ACTION_START, null -> startFilter()
        }
        return START_NOT_STICKY
    }

    private fun startFilter() {
        if (running) return
        startAsForeground()
        val descriptor = try {
            Builder()
                .setSession("Çeri DNS Koruması")
                .setMtu(1500)
                .addAddress(VPN_DNS, 32)
                .addDnsServer(VPN_DNS)
                .addRoute(VPN_DNS, 32)
                .establish()
        } catch (_: Exception) {
            null
        }
        if (descriptor == null) {
            stopSelf()
            return
        }
        tunnel = descriptor
        running = true
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, true).apply()
        packetThread = Thread({ packetLoop(descriptor) }, "Ceri-DNS-Filter").apply { start() }
    }

    private fun startAsForeground() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "Çeri DNS koruması", NotificationManager.IMPORTANCE_LOW))
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notice = builder.setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Çeri DNS koruması etkin")
            .setContentText("Yalnızca DNS istekleri yerel alan adı listesine göre filtreleniyor.")
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notice)
        }
    }

    private fun packetLoop(descriptor: ParcelFileDescriptor) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val buffer = ByteArray(32 * 1024)
        try {
            while (running && !Thread.currentThread().isInterrupted) {
                val length = try { input.read(buffer) } catch (_: Exception) { -1 }
                if (length <= 0) break
                val response = try { handleIpv4DnsPacket(buffer, length) } catch (_: Exception) { null }
                if (response != null) {
                    output.write(response)
                    output.flush()
                }
            }
        } catch (_: Exception) {
            // The TUN descriptor can be closed by Android when VPN consent is revoked.
        } finally {
            try { descriptor.close() } catch (_: Exception) { }
            tunnel = null
            running = false
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, false).apply()
            stopSelf()
        }
    }

    private fun handleIpv4DnsPacket(packet: ByteArray, length: Int): ByteArray? {
        if (length < 28 || (packet[0].toInt() and 0xf0) != 0x40) return null
        val ipHeaderLength = (packet[0].toInt() and 0x0f) * 4
        if (ipHeaderLength < 20 || length < ipHeaderLength + 8) return null
        if ((packet[9].toInt() and 0xff) != OsConstants.IPPROTO_UDP) return null

        // Reject reserved/fragmented IPv4 packets. The first fragment has offset
        // zero too, so checking only the fragment offset would parse it as a full DNS query.
        val fragmentFlagsAndOffset = readU16(packet, 6)
        if (fragmentFlagsAndOffset and 0xBFFF != 0) return null

        val ipTotalLength = readU16(packet, 2)
        if (ipTotalLength < ipHeaderLength + 8 || ipTotalLength > length) return null

        val udp = ipHeaderLength
        val clientPort = readU16(packet, udp)
        val destinationPort = readU16(packet, udp + 2)
        if (destinationPort != 53) return null
        val udpLength = readU16(packet, udp + 4)
        if (udpLength < 20 || udp + udpLength > ipTotalLength) return null
        val dnsOffset = udp + 8
        val dnsQuery = packet.copyOfRange(dnsOffset, udp + udpLength)
        val hostname = parseQuestionHost(dnsQuery) ?: return null

        val response = if (DomainBlocklist.isBlocked(this, hostname)) {
            createErrorResponse(dnsQuery, 3)
        } else {
            forwardDnsOverTls(dnsQuery) ?: createErrorResponse(dnsQuery, 2)
        }
        return buildIpv4UdpResponse(packet, clientPort, response)
    }

    private fun parseQuestionHost(query: ByteArray): String? {
        if (query.size < 17 ||
            (readU16(query, 2) and 0xF800) != 0 || // Query, standard opcode only.
            readU16(query, 4) != 1
        ) return null
        var index = 12
        val labels = mutableListOf<String>()
        while (index < query.size) {
            val size = query[index++].toInt() and 0xff
            if (size == 0) break
            if ((size and 0xc0) != 0 || size > 63 || index + size > query.size) return null
            val label = String(query, index, size, Charsets.US_ASCII)
            if (!label.matches(Regex("[A-Za-z0-9_-]{1,63}"))) return null
            labels += label
            index += size
        }
        if (labels.isEmpty() || index + 4 > query.size) return null
        return labels.joinToString(".").lowercase()
    }

    private fun forwardDnsOverTls(query: ByteArray): ByteArray? {
        var socket: Socket? = null
        var tls: SSLSocket? = null
        return try {
            socket = Socket()
            if (!protect(socket)) return null
            socket.connect(InetSocketAddress(DOT_IP, DOT_PORT), 3000)
            socket.soTimeout = 3000
            tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(socket, DOT_HOST, DOT_PORT, true) as SSLSocket
            val params = tls.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            params.serverNames = listOf(SNIHostName(DOT_HOST))
            tls.sslParameters = params
            tls.startHandshake()

            val output = DataOutputStream(tls.outputStream)
            output.writeShort(query.size)
            output.write(query)
            output.flush()

            val input = DataInputStream(tls.inputStream)
            val size = input.readUnsignedShort()
            if (size !in 12..65507) return null
            ByteArray(size).also { input.readFully(it) }
        } catch (_: Exception) {
            null
        } finally {
            try { tls?.close() } catch (_: Exception) { }
            try { socket?.close() } catch (_: Exception) { }
        }
    }

    private fun createErrorResponse(query: ByteArray, rcode: Int): ByteArray {
        val response = query.copyOf()
        response[2] = (response[2].toInt() or 0x80).toByte()
        response[3] = ((response[3].toInt() and 0xf0) or (rcode and 0x0f)).toByte()
        for (offset in listOf(6, 8, 10)) {
            response[offset] = 0
            response[offset + 1] = 0
        }
        return response
    }

    private fun buildIpv4UdpResponse(request: ByteArray, clientPort: Int, dns: ByteArray): ByteArray {
        val totalLength = 20 + 8 + dns.size
        require(totalLength <= 65535)
        val result = ByteArray(totalLength)
        result[0] = 0x45
        result[1] = 0
        writeU16(result, 2, totalLength)
        writeU16(result, 4, readU16(request, 4))
        writeU16(result, 6, 0x4000)
        result[8] = 64
        result[9] = OsConstants.IPPROTO_UDP.toByte()
        System.arraycopy(request, 16, result, 12, 4)
        System.arraycopy(request, 12, result, 16, 4)
        writeU16(result, 10, ipv4Checksum(result, 20))

        val udp = 20
        writeU16(result, udp, 53)
        writeU16(result, udp + 2, clientPort)
        writeU16(result, udp + 4, 8 + dns.size)
        writeU16(result, udp + 6, 0) // Valid zero UDP checksum for IPv4.
        System.arraycopy(dns, 0, result, udp + 8, dns.size)
        return result
    }

    private fun ipv4Checksum(bytes: ByteArray, headerLength: Int): Int {
        var sum = 0L
        var index = 0
        while (index + 1 < headerLength) {
            sum += ((bytes[index].toInt() and 0xff) shl 8) or (bytes[index + 1].toInt() and 0xff)
            index += 2
        }
        while ((sum ushr 16) != 0L) sum = (sum and 0xffffL) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun readU16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)

    private fun writeU16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value ushr 8).toByte()
        bytes[offset + 1] = value.toByte()
    }

    private fun stopFilter() {
        running = false
        try { tunnel?.close() } catch (_: Exception) { }
        tunnel = null
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, false).apply()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopFilter()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopFilter()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.cepkalkan.DNS_START"
        const val ACTION_STOP = "com.example.cepkalkan.DNS_STOP"
        const val VPN_DNS = "10.89.0.1"
        private const val DOT_IP = "1.1.1.1"
        private const val DOT_HOST = "one.one.one.one"
        private const val DOT_PORT = 853
        private const val CHANNEL = "ceri_dns_filter"
        private const val NOTIFICATION_ID = 7413
        private const val PREFS = "ceri_dns_filter"
        private const val KEY_RUNNING = "running"

        fun isRunning(context: Context): Boolean {
            val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val active = runCatching {
                manager.allNetworks.any { network ->
                    val capabilities = manager.getNetworkCapabilities(network)
                    val linkProperties = manager.getLinkProperties(network)
                    capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                        linkProperties?.dnsServers?.any { it.hostAddress == VPN_DNS } == true
                }
            }.getOrDefault(false)
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_RUNNING, active).apply()
            return active
        }
    }
}
