package com.aibridge.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TreeGuardTest {

    // -------------------------------------------------------------------------
    // Bug 1: tree_generation staleness check (exact bug-report scenarios & edges)
    // -------------------------------------------------------------------------

    @Test
    fun bugReportExactSequence_zeroRejected_currentAccepted_futureRejected() {
        // GET /api/find -> tree_generation = 2
        val r0 = TreeGuard.checkGeneration(hasParam = true, isNull = false, rawValue = 0, currentGen = 2L)
        assertTrue("tree_generation=0 must be rejected", r0 is TreeGuard.GenerationCheckResult.Stale)
        r0 as TreeGuard.GenerationCheckResult.Stale
        assertEquals("stale_node", r0.code)
        assertEquals("tree_generation 0 is stale; current is 2.", r0.message)
        assertEquals("Re-read GET /api/screen and retry with the current generation.", r0.hint)
        assertEquals(2L, r0.currentGeneration)

        val r2 = TreeGuard.checkGeneration(hasParam = true, isNull = false, rawValue = 2, currentGen = 2L)
        assertTrue("matching tree_generation=2 must pass", r2 is TreeGuard.GenerationCheckResult.Valid)
        assertEquals(2L, (r2 as TreeGuard.GenerationCheckResult.Valid).checkedGeneration)

        val r999 = TreeGuard.checkGeneration(hasParam = true, isNull = false, rawValue = 999, currentGen = 2L)
        assertTrue("future tree_generation=999 must be rejected", r999 is TreeGuard.GenerationCheckResult.Stale)
        r999 as TreeGuard.GenerationCheckResult.Stale
        assertEquals("stale_node", r999.code)
        assertEquals("tree_generation 999 is stale; current is 2.", r999.message)
        assertEquals(2L, r999.currentGeneration)
    }

    @Test
    fun olderNegativeAndZeroBeforeFirstReadAreAllRejected() {
        // Older generation (2 vs 4)
        val older = TreeGuard.checkGeneration(true, false, 2, currentGen = 4L)
        assertTrue(older is TreeGuard.GenerationCheckResult.Stale)
        assertEquals("tree_generation 2 is stale; current is 4.", (older as TreeGuard.GenerationCheckResult.Stale).message)

        // Negative generation
        val neg = TreeGuard.checkGeneration(true, false, -5, currentGen = 3L)
        assertTrue(neg is TreeGuard.GenerationCheckResult.Stale)
        assertEquals("tree_generation -5 is stale; current is 3.", (neg as TreeGuard.GenerationCheckResult.Stale).message)

        // Zero when no tree has ever been read yet (currentGen == 0)
        val zeroInit = TreeGuard.checkGeneration(true, false, 0, currentGen = 0L)
        assertTrue("tree_generation=0 must be rejected even when currentGen=0", zeroInit is TreeGuard.GenerationCheckResult.Stale)
        assertEquals(0L, (zeroInit as TreeGuard.GenerationCheckResult.Stale).currentGeneration)
    }

    @Test
    fun omittedOrNullTreeGeneration_isNotRequested() {
        assertEquals(
            TreeGuard.GenerationCheckResult.NotRequested,
            TreeGuard.checkGeneration(hasParam = false, isNull = false, rawValue = null, currentGen = 5L)
        )
        assertEquals(
            TreeGuard.GenerationCheckResult.NotRequested,
            TreeGuard.checkGeneration(hasParam = true, isNull = true, rawValue = null, currentGen = 5L)
        )
    }

    @Test
    fun malformedTreeGeneration_returnsInvalidParam() {
        for (bad in listOf<Any?>("abc", "", true, false, 2.5, Double.NaN, Double.POSITIVE_INFINITY)) {
            val res = TreeGuard.checkGeneration(true, false, bad, currentGen = 2L)
            assertTrue("Expected InvalidParam for $bad, got $res", res is TreeGuard.GenerationCheckResult.InvalidParam)
        }
    }

    @Test
    fun validNumericRepresentations_areParsedStrictly() {
        assertEquals(3L, TreeGuard.parseStrictLong(3))
        assertEquals(3L, TreeGuard.parseStrictLong(3L))
        assertEquals(3L, TreeGuard.parseStrictLong(3.0))
        assertEquals(3L, TreeGuard.parseStrictLong(" 3 "))
        assertEquals(null, TreeGuard.parseStrictLong(3.14))
        assertEquals(null, TreeGuard.parseStrictLong(true))
    }

    @Test
    fun externalForegroundPackageChange_invalidatesMatchingGeneration() {
        val res = TreeGuard.checkGeneration(
            hasParam = true,
            isNull = false,
            rawValue = 2,
            currentGen = 2L,
            lastSnapshotFgPkg = "com.termux",
            liveFgPkg = "com.android.chrome"
        )
        assertTrue(res is TreeGuard.GenerationCheckResult.Stale)
        res as TreeGuard.GenerationCheckResult.Stale
        assertTrue(res.bumpedDueToForegroundChange)
        assertEquals(3L, res.currentGeneration)
        assertEquals("tree_generation 2 is stale; current is 3.", res.message)
    }

    @Test
    fun sameForegroundOrUnknown_doesNotFalsePositive() {
        val same = TreeGuard.checkGeneration(
            hasParam = true, isNull = false, rawValue = 2, currentGen = 2L,
            lastSnapshotFgPkg = "com.termux", liveFgPkg = "com.termux"
        )
        assertTrue(same is TreeGuard.GenerationCheckResult.Valid)

        val unknown = TreeGuard.checkGeneration(
            hasParam = true, isNull = false, rawValue = 2, currentGen = 2L,
            lastSnapshotFgPkg = "com.termux", liveFgPkg = "unknown"
        )
        assertTrue(unknown is TreeGuard.GenerationCheckResult.Valid)
    }

    // -------------------------------------------------------------------------
    // Bug 4: findRecursive captured text matching
    // -------------------------------------------------------------------------

    @Test
    fun matchesCapturedText_emptyTargetDoesNotMatchNonEmptyLiveText() {
        assertTrue(TreeGuard.matchesCapturedText("", "", 0))
        assertFalse(TreeGuard.matchesCapturedText("already filled", "", 0))
        assertTrue(TreeGuard.matchesCapturedText("hello", "hello", 5))
        assertFalse(TreeGuard.matchesCapturedText("hello world", "hello", 5))
        // Truncated text (full length > captured length) allows prefix match
        assertTrue(TreeGuard.matchesCapturedText("hello world truncated", "hello", 21))
        assertFalse(TreeGuard.matchesCapturedText("other text", "hello", 21))
    }

    // -------------------------------------------------------------------------
    // Bug 6: masked password field length verification
    // -------------------------------------------------------------------------

    @Test
    fun verifyMaskedLength_rejectsEmptyHintAndWrongLength() {
        assertTrue(TreeGuard.verifyMaskedLength("secret", "••••••", showingHint = false, allowAppend = false))
        assertFalse("Wrong length must fail", TreeGuard.verifyMaskedLength("secret", "••••", showingHint = false, allowAppend = false))
        assertFalse("Hint must fail", TreeGuard.verifyMaskedLength("secret", "••••••", showingHint = true, allowAppend = false))
        assertFalse("Empty readback must fail", TreeGuard.verifyMaskedLength("secret", "", showingHint = false, allowAppend = false))
        assertFalse("Null readback must fail", TreeGuard.verifyMaskedLength("secret", null, showingHint = false, allowAppend = false))
        assertTrue("Clearing to empty passes when empty", TreeGuard.verifyMaskedLength("", "", showingHint = false, allowAppend = false))
        assertTrue("Append paste passes when length >= typed", TreeGuard.verifyMaskedLength("abc", "••••••", showingHint = false, allowAppend = true))
        assertFalse("Append paste fails when length < typed", TreeGuard.verifyMaskedLength("abcdef", "•••", showingHint = false, allowAppend = true))
    }

    // -------------------------------------------------------------------------
    // Bug 8: key normalization drops blank strings
    // -------------------------------------------------------------------------

    @Test
    fun normalizeKeys_trimsUppercasesAndDropsBlanks() {
        assertEquals(listOf("CTRL", "C"), TreeGuard.normalizeKeys(listOf(" ctrl ", "", "  ", "c")))
        assertEquals(emptyList<String>(), TreeGuard.normalizeKeys(listOf("", "   ")))
    }

    // -------------------------------------------------------------------------
    // v3.5.0: injected / delivered / changed split (blank area tap vs protected dialog)
    // -------------------------------------------------------------------------

    @Test
    fun blankAreaTaps_reportInjectedTrueDeliveredTrueChangedFalse() {
        val windows = listOf(
            // Status bar (top strip, highest layer)
            TreeGuard.WindowHitInfo("com.android.systemui", "system", "StatusBar", 0, 0, 1080, 96, active = false),
            // Navigation bar (bottom strip)
            TreeGuard.WindowHitInfo("com.android.systemui", "system", "NavigationBar", 0, 2260, 1080, 2400, active = false),
            // Vendor inactive full-screen SystemUI overlay
            TreeGuard.WindowHitInfo("com.android.systemui", "system", "", 0, 0, 1080, 2400, active = false),
            // Foreground normal app
            TreeGuard.WindowHitInfo("com.termux", "application", "Termux", 0, 0, 1080, 2400, active = true)
        )

        // Four consecutive taps on blank space at (540, 1300) with no screen change
        for (i in 1..4) {
            val v = TreeGuard.computeDeliveryVerdict(
                injected = true,
                usedGestureOnly = true,
                treeChanged = false,
                appChanged = false,
                eventFired = false,
                afterWindows = windows,
                foregroundPackage = "com.termux",
                screenH = 2400,
                tapX = 540,
                tapY = 1300
            )
            assertTrue("Tap #$i must report injected=true", v.injected)
            assertTrue("Tap #$i on blank area must report delivered=true", v.delivered)
            assertFalse("Tap #$i with unchanged hash must report changed=false", v.changed)
            assertEquals("no_change", v.effect)
            assertFalse("Tap #$i must not be flagged possiblyBlocked", v.possiblyBlocked)
            assertEquals(null, v.blockedBy)
        }
    }

    @Test
    fun tapWithAppChangeOrSystemChange_setsChangedTrueAndEffect() {
        val windows = listOf(
            TreeGuard.WindowHitInfo("com.android.systemui", "system", "StatusBar", 0, 0, 1080, 96, active = false),
            TreeGuard.WindowHitInfo("com.termux", "application", "Termux", 0, 0, 1080, 2400, active = true)
        )
        val appChanged = TreeGuard.computeDeliveryVerdict(
            injected = true, usedGestureOnly = true, treeChanged = true, appChanged = true, eventFired = true,
            afterWindows = windows, foregroundPackage = "com.termux", screenH = 2400, tapX = 540, tapY = 1300
        )
        assertTrue(appChanged.injected)
        assertTrue(appChanged.delivered)
        assertTrue(appChanged.changed)
        assertEquals("app_changed", appChanged.effect)

        val sysChanged = TreeGuard.computeDeliveryVerdict(
            injected = true, usedGestureOnly = true, treeChanged = true, appChanged = false, eventFired = true,
            afterWindows = windows, foregroundPackage = "com.termux", screenH = 2400, tapX = 540, tapY = 1300
        )
        assertTrue(sysChanged.injected)
        assertTrue(sysChanged.delivered)
        assertTrue(sysChanged.changed)
        assertEquals("ime_or_system_changed", sysChanged.effect)
    }

    @Test
    fun tapOnRealPackageInstallerOrPermissionDialog_reportsInjectedTrueDeliveredFalseBlocked() {
        val installerWins = listOf(
            TreeGuard.WindowHitInfo("com.android.systemui", "system", "StatusBar", 0, 0, 1080, 96, active = false),
            TreeGuard.WindowHitInfo("com.google.android.packageinstaller", "application", "Install", 80, 700, 1000, 1700, active = true),
            TreeGuard.WindowHitInfo("com.termux", "application", "Termux", 0, 0, 1080, 2400, active = false)
        )
        val v = TreeGuard.computeDeliveryVerdict(
            injected = true, usedGestureOnly = true, treeChanged = false, appChanged = false, eventFired = false,
            afterWindows = installerWins, foregroundPackage = "com.google.android.packageinstaller",
            screenH = 2400, tapX = 540, tapY = 1200
        )
        assertTrue("Gesture was dispatched so injected=true", v.injected)
        assertFalse("Protected installer dropped touch so delivered=false", v.delivered)
        assertFalse(v.changed)
        assertTrue(v.possiblyBlocked)
        assertEquals("com.google.android.packageinstaller", v.blockedBy)

        val permWins = listOf(
            TreeGuard.WindowHitInfo("com.google.android.permissioncontroller", "application", "Allow?", 80, 700, 1000, 1700, active = true)
        )
        val vPerm = TreeGuard.computeDeliveryVerdict(
            injected = true, usedGestureOnly = true, treeChanged = false, appChanged = false, eventFired = false,
            afterWindows = permWins, foregroundPackage = "com.google.android.permissioncontroller",
            screenH = 2400, tapX = 540, tapY = 1200
        )
        assertTrue(vPerm.injected)
        assertFalse(vPerm.delivered)
        assertTrue(vPerm.possiblyBlocked)
        assertEquals("com.google.android.permissioncontroller", vPerm.blockedBy)
    }

    @Test
    fun failedInjection_reportsInjectedFalseAndDeliveredFalse() {
        val v = TreeGuard.computeDeliveryVerdict(
            injected = false, usedGestureOnly = true, treeChanged = false, appChanged = false, eventFired = false,
            afterWindows = emptyList(), foregroundPackage = "com.termux", screenH = 2400, tapX = 540, tapY = 1300
        )
        assertFalse(v.injected)
        assertFalse(v.delivered)
        assertFalse(v.changed)
        assertFalse(v.possiblyBlocked)
    }
}
