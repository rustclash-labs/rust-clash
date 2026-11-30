package io.github.rustclashlabs.rustclash

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.util.Base64
import android.util.Log
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import io.github.rustclashlabs.rustclash.security.AndroidKeystoreVault
import io.github.rustclashlabs.rustclash.ui.model.MainDestination
import io.github.rustclashlabs.rustclash.ui.model.UiJsonParsers
import io.github.rustclashlabs.rustclash.vpn.NativeBridge
import io.github.rustclashlabs.rustclash.vpn.PerAppMode
import io.github.rustclashlabs.rustclash.vpn.RustClashVpnService
import io.github.rustclashlabs.rustclash.vpn.VpnLifecycleState
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Real-user flow & Android OS resilience E2E suite on KVM-accelerated Android Emulators:
 *
 * 1. Local Mock HTTP Subscription -> real Compose UI import (`ImportPayloadBottomSheet`) ->
 *    `Subscription-Userinfo` metadata parsing -> live subscription refresh (revision 2 adds node)
 * 2. Deep Link (`ACTION_VIEW` `ss://...`) -> explicit confirmation modal (no silent import) -> confirm
 * 3. Per-App VPN `BLOCKLIST`, live routing mode switching (`rule` / `global` / `direct`), real
 *    `tun0` Fake-IP DNS / packet ingress, real Android Deep Doze (`deviceidle force-idle`), and
 *    real Wi-Fi drop/restore (`svc wifi disable` / `enable`)
 * 4. Legacy `AndroidKeystoreVault` (`VAULT_KEY_ACTIVE_YAML`) upgrade migration on non-demo VPN start
 */
@RunWith(AndroidJUnit4::class)
class EmulatorSubscriptionAndResilienceE2eTest {

    companion object {
        private const val TAG = "RustClashFlowE2E"
        private const val VPN_CONSENT_REQ_CODE = 9913
    }

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private lateinit var targetContext: Context
    private lateinit var uiDevice: UiDevice

    @Before
    fun setUp() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        targetContext = instrumentation.targetContext
        uiDevice = UiDevice.getInstance(instrumentation)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runCatching {
                uiDevice.executeShellCommand(
                    "pm grant ${targetContext.packageName} android.permission.POST_NOTIFICATIONS",
                )
            }
        }
        runCatching {
            uiDevice.executeShellCommand(
                "appops set ${targetContext.packageName} ACTIVATE_VPN allow",
            )
        }
        dismissSystemAnrDialogs()
    }

    @Test
    fun mockHttpSubscriptionImportRefreshAndProfileMetadata() {
        assertTrue(NativeBridge.ensureLoaded())
        val stateDir = targetContext.filesDir.absolutePath

        val yamlRev1 = """
            mixed-port: 7890
            mode: rule
            proxies:
              - name: Sub-HK-SS2022
                type: ss
                server: 198.51.100.11
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: mock-sub-pass-1
                udp: true
              - name: Sub-SG-Trojan
                type: trojan
                server: 198.51.100.12
                port: 443
                password: mock-trojan-pass-2
                sni: sg.example.com
                udp: true
            proxy-groups:
              - name: "🚀 Proxy"
                type: select
                proxies:
                  - Sub-HK-SS2022
                  - Sub-SG-Trojan
                  - DIRECT
            rules:
              - DOMAIN-SUFFIX,example.com,🚀 Proxy
              - MATCH,DIRECT
        """.trimIndent() + "\n"

        val yamlRev2 = """
            mixed-port: 7890
            mode: rule
            proxies:
              - name: Sub-HK-SS2022
                type: ss
                server: 198.51.100.11
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: mock-sub-pass-1
                udp: true
              - name: Sub-SG-Trojan
                type: trojan
                server: 198.51.100.12
                port: 443
                password: mock-trojan-pass-2
                sni: sg.example.com
                udp: true
              - name: Sub-JP-Refreshed
                type: ss
                server: 198.51.100.13
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: mock-sub-pass-3
                udp: true
            proxy-groups:
              - name: "🚀 Proxy"
                type: select
                proxies:
                  - Sub-HK-SS2022
                  - Sub-SG-Trojan
                  - Sub-JP-Refreshed
                  - DIRECT
            rules:
              - DOMAIN-SUFFIX,example.com,🚀 Proxy
              - MATCH,DIRECT
        """.trimIndent() + "\n"

        val serverRunning = AtomicBoolean(true)
        val requestCount = AtomicInteger(0)
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val subPort = server.localPort
        val serverThread = thread(name = "e2e-mock-sub") {
            try {
                server.soTimeout = 10_000
                while (serverRunning.get()) {
                    val client = runCatching { server.accept() }.getOrNull() ?: continue
                    client.use { sock ->
                        sock.soTimeout = 4_000
                        val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                        var line = reader.readLine()
                        while (!line.isNullOrEmpty()) {
                            line = reader.readLine()
                        }
                        val hit = requestCount.incrementAndGet()
                        val body = if (hit <= 1) yamlRev1 else yamlRev2
                        val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
                        val resp = "HTTP/1.1 200 OK\r\n" +
                            "Content-Type: text/yaml; charset=utf-8\r\n" +
                            "Subscription-Userinfo: upload=1048576; download=2097152; total=10737418240; expire=1893456000\r\n" +
                            "Content-Length: ${bodyBytes.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        sock.getOutputStream().write(resp.toByteArray(StandardCharsets.UTF_8))
                        sock.getOutputStream().write(bodyBytes)
                        sock.getOutputStream().flush()
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }

        val subUrl = "http://127.0.0.1:$subPort/sub.yaml"
        var importedProfileId: String? = null
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            dismissSystemAnrDialogs()
            composeRule.waitForIdle()

            // Navigate to Nodes tab and open ImportPayloadBottomSheet via the real "+" button.
            val nodesTab = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab) and
                hasText(MainDestination.NODES.label)
            composeRule.onNode(nodesTab).assertIsDisplayed().performClick()
            composeRule.waitForIdle()

            composeRule.onNodeWithContentDescription("添加或导入节点")
                .assertIsDisplayed()
                .performClick()
            composeRule.waitForIdle()

            composeRule.onNode(hasSetTextAction()).performTextInput(subUrl)
            composeRule.onNodeWithText("验证并保存").performScrollTo().performClick()

            // Wait for imported subscription node to render on the live Nodes screen.
            composeRule.waitUntil(timeoutMillis = 15_000L) {
                composeRule.onAllNodesWithText("Sub-HK-SS2022").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.waitForIdle()
            Thread.sleep(350L)
            saveScreenshot("07-nodes-imported-subscription.png")

            // Verify ProfileManager parsed the subscription profile and Subscription-Userinfo metadata.
            val profilesRaw = NativeBridge.nativeGetProfilesSnapshotJson(stateDir)
            Log.i(TAG, "Profiles after mock subscription import: $profilesRaw")
            val parsedProfiles = UiJsonParsers.parseProfilesSnapshot(profilesRaw)
            assertNotNull("Expected valid profiles snapshot: $profilesRaw", parsedProfiles)
            val (activeId, profiles) = parsedProfiles!!
            importedProfileId = activeId
            val activeProfile = profiles.firstOrNull { it.id == activeId }
            assertNotNull("Expected active subscription profile '$activeId' in $profilesRaw", activeProfile)
            assertEquals(10_737_418_240L, activeProfile!!.totalBytes ?: -1L)
            assertEquals(1_048_576L, activeProfile.uploadBytes ?: -1L)
            assertEquals(2_097_152L, activeProfile.downloadBytes ?: -1L)

            // Trigger a real subscription refresh -> Revision 2 must pull in Sub-JP-Refreshed.
            val refreshRaw = NativeBridge.nativeRefreshProfileJson(stateDir, activeId)
            Log.i(TAG, "Subscription refresh response: $refreshRaw")
            val refreshJson = JSONObject(refreshRaw)
            assertTrue("nativeRefreshProfileJson failed: $refreshRaw", refreshJson.optBoolean("ok"))

            val postRefreshSnap = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            assertTrue("Expected refreshed node Sub-JP-Refreshed in snapshot", postRefreshSnap.contains("Sub-JP-Refreshed"))
            assertFalse(
                "Redacted snapshot must never leak mock subscription password",
                postRefreshSnap.contains("mock-sub-pass-3"),
            )
        } finally {
            serverRunning.set(false)
            runCatching { server.close() }
            serverThread.join(2_000L)
            importedProfileId?.let { id ->
                if (id != "default") {
                    runCatching { NativeBridge.nativeDeleteProfileJson(stateDir, id) }
                }
            }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, "Sub-HK-SS2022") }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, "Sub-SG-Trojan") }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, "Sub-JP-Refreshed") }
            scenario.close()
        }
    }

    @Test
    fun deepLinkExternalImportRequiresExplicitUserConfirmation() {
        assertTrue(NativeBridge.ensureLoaded())
        val stateDir = targetContext.filesDir.absolutePath
        val nodeName = "DeepLink-E2E-Node"
        runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, nodeName) }

        val ssCreds = Base64.encodeToString(
            "chacha20-ietf-poly1305:deeplink-secret-42".toByteArray(StandardCharsets.UTF_8),
            Base64.NO_WRAP,
        )
        val deepLinkUri = "ss://$ssCreds@198.51.100.20:8388#$nodeName"
        val deepLinkIntent = Intent(Intent.ACTION_VIEW, Uri.parse(deepLinkUri)).apply {
            setPackage(targetContext.packageName)
        }

        val scenario = ActivityScenario.launch(MainActivity::class.java)
        var originalLaunchIntent: Intent? = null
        try {
            dismissSystemAnrDialogs()
            composeRule.waitForIdle()
            scenario.onActivity { activity ->
                originalLaunchIntent = Intent(activity.intent)
                activity.startActivity(deepLinkIntent)
            }
            composeRule.waitUntil(timeoutMillis = 10_000L) {
                composeRule.onAllNodesWithText("确认外部导入请求").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.waitForIdle()

            // Security invariant: deep link must NEVER silently import before user taps Confirm.
            val beforeConfirm = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            assertFalse(
                "Deep link must not silently import before user confirmation",
                beforeConfirm.contains(nodeName),
            )
            saveScreenshot("08-deeplink-confirm-dialog.png")

            composeRule.onNodeWithText("确认导入 (Import)").assertIsDisplayed().performClick()

            val imported = pollUntil(timeoutMs = 10_000L) {
                NativeBridge.nativeGetNodeManagerSnapshot(stateDir).contains(nodeName)
            }
            assertTrue("Expected $nodeName to be persisted after confirming deep link dialog", imported)
        } finally {
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, nodeName) }
            runCatching {
                scenario.onActivity { activity ->
                    originalLaunchIntent?.let { activity.setIntent(it) }
                }
            }
            scenario.close()
        }
    }

    @Test
    fun perAppBlocklistLiveModeSwitchTunDnsDozeAndWifiRecovery() {
        assertTrue(NativeBridge.ensureLoaded())
        val prefs = targetContext.getSharedPreferences(
            RustClashVpnService.PREFS_VPN_SETTINGS,
            Context.MODE_PRIVATE,
        )
        val originalDemoMode = prefs.getBoolean(RustClashVpnService.KEY_DEMO_MODE, false)
        val originalPerAppMode = prefs.getString(RustClashVpnService.KEY_PER_APP_MODE, null)
        val originalSelectedPkgs = prefs.getStringSet(RustClashVpnService.KEY_SELECTED_PACKAGES, emptySet())?.toSet()

        prefs.edit()
            .putBoolean(RustClashVpnService.KEY_DEMO_MODE, true)
            .putString(RustClashVpnService.KEY_PER_APP_MODE, PerAppMode.BLOCKLIST.name)
            .putStringSet(RustClashVpnService.KEY_SELECTED_PACKAGES, setOf("com.android.settings"))
            .commit()

        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            ensureVpnConsentGranted(scenario)
            startVpnAndAwaitRunning(demoMode = true)

            // 1. Live routing mode hot-switch while TUN is active.
            for (mode in listOf("global", "direct", "rule")) {
                assertTrue("nativeSwitchMode($mode) failed", NativeBridge.nativeSwitchMode(mode))
                val st = JSONObject(NativeBridge.nativeGetStatusJson())
                assertEquals("Expected live mode=$mode: $st", mode, st.optString("mode"))
            }

            // 2. Drive real UID-2000 packets + DNS query through kernel tun0 -> smoltcp.
            uiDevice.executeShellCommand("ping -c 2 -W 1 198.19.255.254")
            uiDevice.executeShellCommand("ping -c 1 -W 2 example.com")
            val tunTrafficOk = pollUntil(timeoutMs = 5_000L) {
                val st = JSONObject(NativeBridge.nativeGetStatusJson())
                st.optLong("tunRxPackets") > 0L && st.optLong("tunTxPackets") > 0L
            }
            val tunStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            Log.i(TAG, "Post-TUN DNS/ping status: $tunStatus")
            assertTrue("Expected tunRxPackets > 0 and tunTxPackets > 0: $tunStatus", tunTrafficOk)

            // 3. Real Android Deep Doze entry & wake recovery.
            val forceIdleOut = uiDevice.executeShellCommand("dumpsys deviceidle force-idle")
            Log.i(TAG, "deviceidle force-idle: $forceIdleOut")
            Thread.sleep(1_200L)
            val unforceOut = uiDevice.executeShellCommand("dumpsys deviceidle unforce")
            Log.i(TAG, "deviceidle unforce: $unforceOut")
            Thread.sleep(500L)

            val postDozeStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            assertTrue(
                "VPN must remain running after Doze force-idle/unforce cycle: $postDozeStatus",
                postDozeStatus.optBoolean("running"),
            )

            // 4. Real Wi-Fi disable/enable network transition while VPN is running.
            uiDevice.executeShellCommand("svc wifi disable")
            Thread.sleep(1_500L)
            uiDevice.executeShellCommand("svc wifi enable")
            Thread.sleep(1_500L)

            val postWifiStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            Log.i(TAG, "Post Wi-Fi toggle status: $postWifiStatus")
            assertTrue(
                "VPN must stay alive across real Wi-Fi drop/restore: $postWifiStatus",
                postWifiStatus.optBoolean("running"),
            )

            stopVpnAndAwaitDisconnected()
        } finally {
            runCatching { uiDevice.executeShellCommand("dumpsys deviceidle unforce") }
            runCatching { uiDevice.executeShellCommand("svc wifi enable") }
            runCatching { stopVpnAndAwaitDisconnected() }
            prefs.edit()
                .putBoolean(RustClashVpnService.KEY_DEMO_MODE, originalDemoMode)
                .apply {
                    if (originalPerAppMode != null) {
                        putString(RustClashVpnService.KEY_PER_APP_MODE, originalPerAppMode)
                    } else {
                        remove(RustClashVpnService.KEY_PER_APP_MODE)
                    }
                    if (!originalSelectedPkgs.isNullOrEmpty()) {
                        putStringSet(RustClashVpnService.KEY_SELECTED_PACKAGES, originalSelectedPkgs)
                    } else {
                        remove(RustClashVpnService.KEY_SELECTED_PACKAGES)
                    }
                }
                .commit()
            scenario.close()
        }
    }

    @Test
    fun legacyKeystoreVaultMigrationOnNonDemoVpnStart() {
        assertTrue(NativeBridge.ensureLoaded())
        val stateDir = targetContext.filesDir.absolutePath
        val legacyNodeName = "Legacy-Migrated-SS"

        // Ensure active profile has 0 proxies so legacy migration path is deterministically triggered.
        val existingSnap = JSONObject(NativeBridge.nativeGetNodeManagerSnapshot(stateDir))
        val existingNodes = existingSnap.optJSONArray("nodes")
        if (existingNodes != null) {
            for (i in 0 until existingNodes.length()) {
                val n = existingNodes.optJSONObject(i)?.optString("name").orEmpty()
                if (n.isNotEmpty()) {
                    runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, n) }
                }
            }
        }

        val legacyYaml = """
            mixed-port: 7890
            mode: rule
            proxies:
              - name: $legacyNodeName
                type: ss
                server: 198.51.100.30
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: legacy-vault-pass
                udp: true
            proxy-groups:
              - name: PROXY
                type: select
                proxies:
                  - $legacyNodeName
                  - DIRECT
            rules:
              - MATCH,DIRECT
        """.trimIndent() + "\n"

        AndroidKeystoreVault.putEncryptedString(
            targetContext,
            RustClashVpnService.VAULT_KEY_ACTIVE_YAML,
            legacyYaml,
        )
        assertNotNull(
            AndroidKeystoreVault.getDecryptedString(targetContext, RustClashVpnService.VAULT_KEY_ACTIVE_YAML),
        )

        val prefs = targetContext.getSharedPreferences(
            RustClashVpnService.PREFS_VPN_SETTINGS,
            Context.MODE_PRIVATE,
        )
        val originalDemoMode = prefs.getBoolean(RustClashVpnService.KEY_DEMO_MODE, false)
        prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, false).commit()

        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            ensureVpnConsentGranted(scenario)
            startVpnAndAwaitRunning(demoMode = false)

            val st = JSONObject(NativeBridge.nativeGetStatusJson())
            assertTrue("Expected running=true after legacy vault migration: $st", st.optBoolean("running"))
            assertFalse("Expected demoActive=false for migrated real profile: $st", st.optBoolean("demoActive"))

            // RustClashVpnService must delete the legacy Keystore blob once migrated into ProfileManager.
            val legacyCleared = pollUntil(timeoutMs = 5_000L) {
                AndroidKeystoreVault.getDecryptedString(
                    targetContext,
                    RustClashVpnService.VAULT_KEY_ACTIVE_YAML,
                ) == null
            }
            assertTrue("Expected legacy VAULT_KEY_ACTIVE_YAML to be removed after migration", legacyCleared)

            val migratedSnap = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            assertTrue(
                "Expected migrated node $legacyNodeName in ProfileManager snapshot: $migratedSnap",
                migratedSnap.contains(legacyNodeName),
            )

            stopVpnAndAwaitDisconnected()
        } finally {
            runCatching { stopVpnAndAwaitDisconnected() }
            runCatching {
                AndroidKeystoreVault.removeEncryptedKey(targetContext, RustClashVpnService.VAULT_KEY_ACTIVE_YAML)
            }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, legacyNodeName) }
            prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, originalDemoMode).commit()
            scenario.close()
        }
    }

    private fun ensureVpnConsentGranted(scenario: ActivityScenario<MainActivity>) {
        if (VpnService.prepare(targetContext) == null) {
            return
        }
        scenario.onActivity { activity ->
            val prep = VpnService.prepare(activity)
            if (prep != null) {
                @Suppress("DEPRECATION")
                activity.startActivityForResult(prep, VPN_CONSENT_REQ_CODE)
            }
        }
        val okButton = uiDevice.wait(Until.findObject(By.res("android:id/button1")), 8_000L)
            ?: uiDevice.wait(Until.findObject(By.text("OK")), 3_000L)
            ?: uiDevice.wait(Until.findObject(By.text("Allow")), 2_000L)
            ?: uiDevice.wait(Until.findObject(By.text("确定")), 2_000L)
        okButton?.click()
        val consented = pollUntil(timeoutMs = 8_000L) {
            VpnService.prepare(targetContext) == null
        }
        assertTrue("VpnService.prepare must return null after granting consent", consented)
    }

    private fun startVpnAndAwaitRunning(demoMode: Boolean) {
        val startIntent = Intent(targetContext, RustClashVpnService::class.java).apply {
            action = RustClashVpnService.ACTION_START_VPN
            putExtra(RustClashVpnService.EXTRA_DEMO_MODE, demoMode)
        }
        assertTrue(
            "safeStartVpnForegroundService failed",
            RustClashVpnService.safeStartVpnForegroundService(targetContext, startIntent),
        )
        val running = pollUntil(timeoutMs = 15_000L) {
            RustClashVpnService.stateTracker.state == VpnLifecycleState.RUNNING &&
                JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
        }
        assertTrue(
            "RustClashVpnService failed to start (demoMode=$demoMode, state=${RustClashVpnService.stateTracker.state}, " +
                "lastError=${RustClashVpnService.stateTracker.lastError}, status=${NativeBridge.nativeGetStatusJson()})",
            running,
        )
    }

    private fun stopVpnAndAwaitDisconnected() {
        val stopIntent = Intent(targetContext, RustClashVpnService::class.java).apply {
            action = RustClashVpnService.ACTION_STOP_VPN
        }
        RustClashVpnService.safeRequestStopVpn(targetContext, stopIntent)
        val stopped = pollUntil(timeoutMs = 10_000L) {
            RustClashVpnService.stateTracker.state == VpnLifecycleState.DISCONNECTED &&
                !JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
        }
        assertTrue(
            "RustClashVpnService failed to stop cleanly (state=${RustClashVpnService.stateTracker.state}, " +
                "status=${NativeBridge.nativeGetStatusJson()})",
            stopped,
        )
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

    private fun saveScreenshot(fileName: String) {
        dismissSystemAnrDialogs()
        val dir = targetContext.getExternalFilesDir("e2e-screenshots") ?: return
        dir.mkdirs()
        val outFile = File(dir, fileName)
        val ok = uiDevice.takeScreenshot(outFile)
        uiDevice.executeShellCommand("mkdir -p /data/local/tmp/rustclash-e2e-screenshots")
        uiDevice.executeShellCommand(
            "cp ${outFile.absolutePath} /data/local/tmp/rustclash-e2e-screenshots/$fileName",
        )
        Log.i(TAG, "Screenshot ${outFile.absolutePath}: ok=$ok (${outFile.length()} bytes)")
    }

    private fun pollUntil(timeoutMs: Long, intervalMs: Long = 150L, condition: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (runCatching(condition).getOrDefault(false)) {
                return true
            }
            Thread.sleep(intervalMs)
        }
        return runCatching(condition).getOrDefault(false)
    }
}
