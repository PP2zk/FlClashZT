package com.follow.clash.service

import com.follow.clash.common.AccessControlMode
import com.follow.clash.service.models.AccessControlProps

fun main() {
    val own = "example.flclash"
    val selected = "example.selected"
    val other = "example.other"
    val props = AccessControlProps(true, AccessControlMode.REJECT_SELECTED, listOf(selected), listOf(selected, own))

    val rejectSelected = ProxyAccessControl(props, own)
    check(rejectSelected.enabled)
    check(rejectSelected.bypassesProxy(arrayOf(selected)))
    check(rejectSelected.bypassesProxy(arrayOf(other, selected)))
    check(!rejectSelected.bypassesProxy(arrayOf(other)))
    check(!rejectSelected.bypassesProxy(arrayOf(own)))
    check(!rejectSelected.bypassesProxy(emptyArray()))

    val acceptSelected = ProxyAccessControl(props.copy(mode = AccessControlMode.ACCEPT_SELECTED), own)
    check(acceptSelected.enabled)
    check(!acceptSelected.bypassesProxy(arrayOf(selected)))
    check(!acceptSelected.bypassesProxy(arrayOf(other, selected)))
    check(!acceptSelected.bypassesProxy(arrayOf(own)))
    check(acceptSelected.bypassesProxy(arrayOf(other)))
    check(!acceptSelected.bypassesProxy(emptyArray()))

    val disabled = ProxyAccessControl(props.copy(enable = false), own)
    check(!disabled.enabled)
    check(!disabled.bypassesProxy(arrayOf(selected)))
    check(!ProxyAccessControl(props.copy(rejectList = listOf(own)), own).enabled)
    val acceptNone = ProxyAccessControl(props.copy(mode = AccessControlMode.ACCEPT_SELECTED, acceptList = emptyList()), own)
    check(acceptNone.enabled)
    check(acceptNone.bypassesProxy(arrayOf(other)))
    check(!acceptNone.bypassesProxy(arrayOf(own)))

    println("PASS: disabled, reject selected, accept selected, empty lists, shared UID, and unknown owner")
}
