package com.follow.clash.service

import com.follow.clash.service.models.CIDR
import java.net.InetAddress

fun main() {
    val leaving = UnderlayCandidate("old", true, true, 10, 1)
    val replacement = UnderlayCandidate("new", true, false, 4, 2)
    check(chooseUnderlay(emptyList<UnderlayCandidate<String>>()) == null)
    check(chooseUnderlay(listOf(leaving)) == "old")
    check(chooseUnderlay(listOf(leaving, replacement.copy(validated = false))) == "old")
    check(chooseUnderlay(listOf(leaving, replacement)) == "new")
    check(chooseUnderlay(listOf(replacement, leaving.copy(losing = false, priority = 0))) == "old")
    fun routes(vararg texts: String) = texts.map {
        CIDR(InetAddress.getByName(it.substringBefore('/')), it.substringAfter('/').toInt())
    }
    val dual = routes("10.20.0.0/16", "fd12:3456::/48")
    val wifi = routes("192.0.2.10/24", "fe80::1/64").map { it.address }
    val internet = wifi + InetAddress.getByName("2001:db8::7")
    check(!supportsInternetV6(wifi, true))
    check(!supportsInternetV6(wifi + InetAddress.getByName("fd12::1"), true))
    check(!supportsInternetV6(internet, false))
    check(supportsInternetV6(internet, true))
    // Controller changes inside captured defaults stay in the bridge.
    val capture = TunRoutes(routes("10.0.0.0/8", "::/0"), dual)
    check(capture.extra.isEmpty())
    check(!capture.needsReplacement(routes("fd99::/64")))
    check(!capture.needsReplacement(emptyList()))
    check(capture.needsReplacement(routes("192.168.0.0/16", "fd99::/64")))
    val defaults = routes("0.0.0.0/0", "::/0")
    check(!TunRoutes(defaults, emptyList()).needsReplacement(dual))
    check(TunRoutes(defaults, dual).prefixes().isEmpty())
    check(!TunRoutes(defaults, dual).needsReplacement(emptyList()))
    val v4 = routes("10.0.0.0/8")
    val partial = TunRoutes(v4, dual)
    check(partial.extra == dual.takeLast(1))
    check(partial.needsReplacement(emptyList()))
    check(TunRoutes(v4, emptyList()).needsReplacement(dual))
    check(TunRoutes(routes("::/0"), emptyList()).needsReplacement(dual))
    val halves = routes("10.20.0.0/17", "10.20.128.0/17")
    check(!TunRoutes(halves, emptyList()).needsReplacement(dual.take(1)))
    check(TunRoutes(halves.take(1), emptyList()).needsReplacement(dual.take(1)))
    check(!TunRoutes(halves.take(1), dual.take(1)).needsReplacement(halves.takeLast(1)))
    check(TunRoutes(halves.take(1), dual.take(1)).needsReplacement(halves.take(1)))
    check(TunRoutes(emptyList(), routes("::/1")).needsReplacement(routes("8000::/1")))
    check(!TunRoutes(emptyList(), dual).needsReplacement(dual.reversed()))
    println("PASS: dual stack, partial coverage, adjacent prefixes, growth and withdrawal")
}
