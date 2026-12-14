package com.follow.clash.service

import com.follow.clash.common.AccessControlMode
import com.follow.clash.service.models.AccessControlProps

internal class ProxyAccessControl(val options: AccessControlProps, private val ownPackage: String) {
    private val onlySelected = options.mode == AccessControlMode.ACCEPT_SELECTED
    private val selected = if (onlySelected) {
        options.acceptList.toSet()
    } else {
        options.rejectList.toSet() - ownPackage
    }
    val enabled = options.enable && (onlySelected || selected.isNotEmpty())

    fun bypassesProxy(packages: Array<out String>): Boolean {
        if (!enabled || packages.isEmpty() || ownPackage in packages) return false
        val selectedUid = packages.any(selected::contains)
        return if (onlySelected) !selectedUid else selectedUid
    }
}
