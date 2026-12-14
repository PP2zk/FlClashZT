package com.follow.clash.service

import android.content.Context
import com.follow.clash.service.models.CIDR
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale

object ZeroTierNetworks {
    data class Snapshot(val json: String, val routes: List<CIDR>, val hasNetworks: Boolean)

    private const val fileName = "zerotier-networks.json"
    private val idPattern = Regex("[0-9a-fA-F]{16}")
    private val ipv6Pattern = Regex("[0-9a-fA-F:.]+")
    private val ipv4Part = Regex("0|[1-9][0-9]{0,2}")
    private val reserved = listOf(prefix("172.19.0.0/30"), prefix("fdfe:dcba:9876::/126"))

    fun load(context: Context): Snapshot {
        val file = File(context.filesDir, fileName)
        val text = if (file.exists()) file.readText() else
            context.assets.open(fileName).bufferedReader().use { it.readText() }
        return parse(text)
    }

    fun save(context: Context, text: String): Snapshot {
        val snapshot = parse(text)
        val file = File(context.filesDir, fileName)
        val temp = File.createTempFile("zerotier-networks-", ".tmp", context.noBackupFilesDir)
        try {
            temp.outputStream().use {
                it.write(snapshot.json.toByteArray(Charsets.UTF_8))
                it.fd.sync()
            }
            check(temp.renameTo(file)) { "Could not save ZeroTier networks" }
        } finally {
            temp.delete()
        }
        return snapshot
    }

    private fun parse(text: String): Snapshot {
        val input = JSONArray(text)
        val output = JSONArray()
        val ids = mutableSetOf<String>()
        val routes = mutableSetOf<CIDR>()
        for (i in 0 until input.length()) {
            val entry = input.getJSONObject(i)
            val id = entry.getString("id").trim().lowercase(Locale.ROOT)
            require(idPattern.matches(id) && id.any { it != '0' }) { "Enter a nonzero 16-digit hexadecimal network ID." }
            require(ids.add(id)) { "That ZeroTier network has already been added." }
            val inputRoutes = if (entry.has("routes")) entry.getJSONArray("routes") else JSONArray()
            val outputRoutes = JSONArray()
            val own = mutableSetOf<CIDR>()
            for (j in 0 until inputRoutes.length()) {
                val route = prefix(inputRoutes.getString(j).trim())
                val cidr = "${route.address.hostAddress}/${route.prefixLength}"
                require(!route.address.isLoopbackAddress) { "Prefix $cidr is a loopback route." }
                require(reserved.none { it.contains(route.address) || route.contains(it.address) }) {
                    "Prefix $cidr overlaps the FlClash VPN interface."
                }
                if (!own.add(route)) continue
                require(routes.add(route)) { "Prefix $cidr is already assigned to another ZeroTier network." }
                outputRoutes.put(cidr)
            }
            output.put(JSONObject().put("id", id).put("routes", outputRoutes))
        }
        return Snapshot(output.toString(), routes.toList(), ids.isNotEmpty())
    }

    fun managedRoutes(json: String): List<CIDR> {
        val input = JSONArray(json)
        return List(input.length()) { prefix(input.getString(it)) }
    }

    private fun CIDR.contains(other: InetAddress): Boolean =
        address.address.size == other.address.size && address == networkAddress(other, prefixLength)

    private fun networkAddress(address: InetAddress, bits: Int): InetAddress {
        return InetAddress.getByAddress(address.address.mapIndexed { index, byte ->
            val keep = (bits - index * 8).coerceIn(0, 8)
            (byte.toInt() and (0xff shl (8 - keep))).toByte()
        }.toByteArray())
    }

    private fun prefix(text: String): CIDR {
        fun bad(): Nothing = throw IllegalArgumentException("Invalid CIDR prefix: $text")
        val pieces = text.split('/')
        if (pieces.size != 2) bad()
        val host = pieces[0]
        val bits = pieces[1].toIntOrNull() ?: bad()
        val address = if (':' in host) {
            if (!ipv6Pattern.matches(host) || bits !in 0..128) bad()
            runCatching { InetAddress.getByName(host) }.getOrNull() as? Inet6Address ?: bad()
        } else {
            val parts = host.split('.')
            if (parts.size != 4 || bits !in 0..32) bad()
            val bytes = parts.map {
                if (!ipv4Part.matches(it) || it.toInt() > 255) bad()
                it.toInt().toByte()
            }.toByteArray()
            InetAddress.getByAddress(bytes)
        }
        return CIDR(networkAddress(address, bits), bits)
    }
}
