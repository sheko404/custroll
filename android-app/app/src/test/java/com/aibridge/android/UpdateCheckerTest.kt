package com.aibridge.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateCheckerTest {

    @Test
    fun gitHubUrlsPointToConfiguredRepository() {
        val verUrl = UpdateChecker.getGitHubVersionJsonUrl("sheko404/custroll")
        val apkUrl = UpdateChecker.getGitHubDefaultApkUrl("sheko404/custroll")
        val apiUrl = UpdateChecker.getGitHubLatestApiUrl("sheko404/custroll")

        assertEquals("https://github.com/sheko404/custroll/releases/latest/download/version.json", verUrl)
        assertEquals("https://github.com/sheko404/custroll/releases/latest/download/custroll.apk", apkUrl)
        assertEquals("https://api.github.com/repos/sheko404/custroll/releases/latest", apiUrl)
        assertEquals("", BridgeConfig.DEFAULT_SERVER_URL)
        assertEquals("sheko404/custroll", BridgeConfig.GITHUB_REPO)
    }

    @Test
    fun compareSemverOrdersVersionsCorrectly() {
        assertTrue(UpdateChecker.compareSemver("v3.8.4", "3.8.3") > 0)
        assertTrue(UpdateChecker.compareSemver("v4.0.0", "3.9.9") > 0)
        assertEquals(0, UpdateChecker.compareSemver("v3.8.3", "3.8.3"))
        assertTrue(UpdateChecker.compareSemver("v3.8.2", "3.8.3") < 0)
    }

    @Test
    fun normalizeServerUrlHandlesSchemesCleanly() {
        assertEquals("", BridgeConfig.normalizeServerUrl("   "))
        assertEquals("wss://bridge.example.com", BridgeConfig.normalizeServerUrl("https://bridge.example.com/"))
        assertEquals("ws://localhost:8765", BridgeConfig.normalizeServerUrl("http://localhost:8765/"))
        assertEquals("wss://bridge.example.com", BridgeConfig.normalizeServerUrl("bridge.example.com"))
        assertEquals("wss://bridge.example.com", BridgeConfig.normalizeServerUrl("wss://bridge.example.com/"))
    }
}
