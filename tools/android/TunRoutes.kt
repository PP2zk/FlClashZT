package com.follow.clash.service

import com.follow.clash.service.models.CIDR
import java.math.BigInteger
import java.net.Inet6Address
import java.net.InetAddress

// A losing link can still carry traffic until Android reports onLost.
// Rank a snapshot so callbacks cannot change the comparator midway.
internal data class UnderlayCandidate<T>(
    val value: T,
    val validated: Boolean,
    val losing: Boolean,
    val priority: Int,
    val handle: Long,
)

internal fun <T> chooseUnderlay(links: Collection<UnderlayCandidate<T>>): T? =
    links.minWithOrNull(compareBy({ !it.validated }, { it.losing }, { it.priority }, { it.handle }))?.value

internal fun supportsInternetV6(addresses: List<InetAddress>, defaultRoute: Boolean) =
    defaultRoute && addresses.any {
        it is Inet6Address && !it.isLinkLocalAddress && !it.isLoopbackAddress &&
            !it.isAnyLocalAddress && !it.isMulticastAddress && !it.isSiteLocalAddress &&
            (it.address[0].toInt() and 0xfe) != 0xfc
    }

// Keep the native stack dual-stack, but expose only usable families to Android.
internal data class V6Plan(val address: Boolean, val directDefault: Boolean) {
    companion object {
        fun forLink(proxy: Boolean, physical: Boolean, managed: Collection<CIDR>) =
            V6Plan(proxy || physical || managed.any { it.address is Inet6Address }, physical && !proxy)
    }
}

// Only extra Android routes need a withdrawal guard on the old descriptor.
// The bridge still routes against the full controller snapshot.
internal class TunRoutes(private val base: List<CIDR>, managed: Collection<CIDR>, val v6: V6Plan = V6Plan(false, false)) {
    private data class Span(val size: Int, val start: BigInteger, val end: BigInteger)

    private fun CIDR.span(): Span {
        val bytes = address.address
        val width = bytes.size * 8 - prefixLength
        val start = BigInteger(1, bytes).shiftRight(width).shiftLeft(width)
        return Span(bytes.size, start, start + BigInteger.ONE.shiftLeft(width))
    }

    private fun coverage(routes: Collection<CIDR>): List<Span> {
        val merged = mutableListOf<Span>()
        for (span in routes.map { it.span() }.sortedWith(compareBy({ it.size }, { it.start }))) {
            val last = merged.lastOrNull()
            if (last != null && last.size == span.size && last.end >= span.start) {
                merged[merged.lastIndex] = last.copy(end = last.end.max(span.end))
            } else merged.add(span)
        }
        return merged
    }

    private val original = coverage(base)
    val extra = managed.filter { route ->
        val p = route.span()
        original.none { it.size == p.size && it.start <= p.start && it.end >= p.end }
    }
    private val installed = coverage(base + extra)

    fun needsReplacement(wanted: Collection<CIDR>) = coverage(base + wanted) != installed

    fun prefixes() = extra.map { "${it.address.hostAddress}/${it.prefixLength}" }
    fun basePrefixes() = base.map { "${it.address.hostAddress}/${it.prefixLength}" }
}
