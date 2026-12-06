package com.arman.firefoxvpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkConnectivityTest {
    @Test
    fun internetMustBeValidatedBeforeTheVpnTreatsItAsAvailable() {
        assertTrue(hasPublicInternet(internet = true, validated = true))
        assertFalse(hasPublicInternet(internet = true, validated = false))
        assertFalse(hasPublicInternet(internet = false, validated = true))
    }
}
