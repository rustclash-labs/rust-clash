package io.github.rustclashlabs.rustclash

import android.os.Build
import android.util.Log
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import io.github.rustclashlabs.rustclash.ui.model.MainDestination
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Real Jetpack Compose UI navigation & screenshot capture test on a KVM Android Emulator.
 *
 * Launches [MainActivity], navigates through all five primary bottom-navigation destinations,
 * verifies each screen renders without crashes or ANRs, and saves real device PNG screenshots
 * for GitHub Actions artifact inspection.
 */
@RunWith(AndroidJUnit4::class)
class EmulatorUiNavigationE2eTest {

    companion object {
        private const val TAG = "RustClashUiE2E"
    }

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private lateinit var uiDevice: UiDevice

    @Before
    fun setUp() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        uiDevice = UiDevice.getInstance(instrumentation)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runCatching {
                uiDevice.executeShellCommand(
                    "pm grant ${instrumentation.targetContext.packageName} android.permission.POST_NOTIFICATIONS",
                )
            }
        }
        dismissSystemAnrDialogs()
    }

    @Test
    fun fiveMainTabsRenderCleanlyAndCaptureScreenshots() {
        dismissSystemAnrDialogs()
        composeRule.waitForIdle()
        // Verify Home screen brand header renders on real Android Surface.
        assertTrue(
            "Expected RustClash brand title on Home screen",
            composeRule.onAllNodesWithText("RustClash").fetchSemanticsNodes().isNotEmpty(),
        )
        captureTabScreenshot("01-home.png")

        val tabSteps = listOf(
            MainDestination.NODES to "02-nodes.png",
            MainDestination.RULES to "03-rules.png",
            MainDestination.PROFILES to "04-profiles.png",
            MainDestination.SETTINGS to "05-settings.png",
            MainDestination.HOME to "01-home-return.png",
        )

        val displayWidth = uiDevice.displayWidth.toFloat()
        val displayHeight = uiDevice.displayHeight.toFloat()
        for ((destination, screenshotName) in tabSteps) {
            val tabMatcher = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab) and
                hasText(destination.label)
            val tabNode = composeRule.onNode(tabMatcher).assertIsDisplayed()
            val bounds = tabNode.fetchSemanticsNode().boundsInRoot
            assertTrue(
                "Tab ${destination.label} clipped/out-of-viewport under Edge-to-Edge: bounds=$bounds screen=${displayWidth}x$displayHeight",
                bounds.left >= 0f && bounds.top >= 0f &&
                    bounds.right <= displayWidth + 1f && bounds.bottom <= displayHeight + 1f &&
                    bounds.width > 10f && bounds.height > 10f,
            )
            tabNode.performClick()
            composeRule.waitForIdle()
            Thread.sleep(350L)
            captureTabScreenshot(screenshotName)
        }
    }

    @Test
    fun darkModeAndLargeFontScaleVisualCapture() {
        dismissSystemAnrDialogs()
        composeRule.waitForIdle()
        try {
            val settingsTab = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab) and
                hasText(MainDestination.SETTINGS.label)
            composeRule.onNode(settingsTab).assertIsDisplayed().performClick()
            composeRule.waitForIdle()

            // Switch to Dark Mode via inline segmented control on Settings screen.
            composeRule.onAllNodesWithText("深色").onLast().assertIsDisplayed().performClick()
            composeRule.waitForIdle()

            // Apply 1.3x large system font scale (also exercises Activity recreation & state restore).
            uiDevice.executeShellCommand("settings put system font_scale 1.3")
            Thread.sleep(900L)
            dismissSystemAnrDialogs()
            composeRule.waitForIdle()

            val darkSteps = listOf(
                MainDestination.SETTINGS to "09-dark-settings-large-font.png",
                MainDestination.HOME to "10-dark-home-large-font.png",
                MainDestination.NODES to "11-dark-nodes-large-font.png",
                MainDestination.RULES to "12-dark-rules-large-font.png",
            )
            for ((destination, screenshotName) in darkSteps) {
                val tabMatcher = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab) and
                    hasText(destination.label)
                composeRule.onNode(tabMatcher).assertIsDisplayed().performClick()
                composeRule.waitForIdle()
                Thread.sleep(400L)
                captureTabScreenshot(screenshotName)
            }
        } finally {
            runCatching { uiDevice.executeShellCommand("settings put system font_scale 1.0") }
            runCatching {
                val ctx = InstrumentationRegistry.getInstrumentation().targetContext
                ctx.getSharedPreferences(
                    io.github.rustclashlabs.rustclash.vpn.RustClashVpnService.PREFS_VPN_SETTINGS,
                    android.content.Context.MODE_PRIVATE,
                ).edit().putString(
                    io.github.rustclashlabs.rustclash.vpn.RustClashVpnService.KEY_THEME_MODE,
                    "SYSTEM",
                ).commit()
            }
        }
    }

    private fun dismissSystemAnrDialogs() {
        repeat(2) {
            val closeBtn = uiDevice.findObject(By.res("android:id/aerr_close"))
                ?: uiDevice.findObject(By.text("Close app"))
                ?: return
            closeBtn.click()
            uiDevice.waitForIdle(1_000L)
        }
    }

    private fun captureTabScreenshot(fileName: String) {
        dismissSystemAnrDialogs()
        val dir = InstrumentationRegistry.getInstrumentation()
            .targetContext
            .getExternalFilesDir("e2e-screenshots") ?: return
        dir.mkdirs()
        val outFile = File(dir, fileName)
        val ok = uiDevice.takeScreenshot(outFile)
        uiDevice.executeShellCommand("mkdir -p /data/local/tmp/rustclash-e2e-screenshots")
        uiDevice.executeShellCommand(
            "cp ${outFile.absolutePath} /data/local/tmp/rustclash-e2e-screenshots/$fileName",
        )
        Log.i(TAG, "Captured UI screenshot ${outFile.absolutePath}: ok=$ok (${outFile.length()} bytes)")
        assertTrue("Screenshot $fileName must be non-empty", ok && outFile.length() > 1024L)
    }
}
