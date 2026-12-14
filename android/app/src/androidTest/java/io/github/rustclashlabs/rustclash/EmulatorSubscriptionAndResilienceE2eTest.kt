package io.github.rustclashlabs.rustclash

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Process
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
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/**
 * Real-user flow & Android OS resilience E2E suite on KVM-accelerated Android Emulators
 * (100% offline/deterministic — zero external internet dependencies):
 *
 * 1. Local Mock HTTP Subscription -> real Compose UI import (`ImportPayloadBottomSheet`) ->
 *    `Subscription-Userinfo` metadata parsing -> live subscription refresh (revision 2 adds node)
 * 2. Deep Link (`ACTION_VIEW` `ss://...`) -> explicit confirmation modal (no silent import) -> confirm
 * 3. Per-App VPN `BLOCKLIST`, live routing mode switching (`rule` / `global` / `direct`), real
 *    UID-2000 `tun0` Fake-IP DNS (UDP + TCP-over-`smoltcp`) & DemoCluster HTTP forwarding baseline,
 *    live DemoCluster node switching (SS-2022 / AnyTLS-v2 / VLESS-PQ), real Android Deep Doze +
 *    screen sleep/wake recovery, real Wi-Fi drop/restore (and Wi-Fi <-> Cellular handoff when
 *    cellular is active), and real Airplane Mode toggle recovery — asserting real post-recovery
 *    data-plane traffic (never just `running == true`)
 * 4. Real non-demo Subscription Update Failure Rollback Persistence (malformed YAML, HTTP 500,
 *    runtime validation failure, and unreachable server) verifying immediate live `tun0` HTTP +
 *    DNS usability, intact persisted YAML/profile state, and clean cold VPN restart from disk
 * 5. Legacy `AndroidKeystoreVault` (`VAULT_KEY_ACTIVE_YAML`) upgrade migration on non-demo VPN start
 */
@RunWith(AndroidJUnit4::class)
class EmulatorSubscriptionAndResilienceE2eTest {

    companion object {
        private const val TAG = "RustClashFlowE2E"
        private const val VPN_CONSENT_REQ_CODE = 9913
        private const val TUN_DNS_IP = "198.19.255.254"
        private const val TUN_DNS_PORT = 53
        private const val TUN_SYNTHETIC_HTTP_FAKE_IP = "198.19.200.77"
        private const val TUN_SYNTHETIC_HTTP_HOST = "e2e-tun.rustclash.test"
        private const val UID_SHELL = 2000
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

        val echoServer = LocalHttpEchoServer()
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            ensureVpnConsentGranted(scenario)
            startVpnAndAwaitRunning(demoMode = true)

            val initialStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            assertStatusRunningAndTunAlive("initial", initialStatus)
            assertTrue("Expected demoActive=true: $initialStatus", initialStatus.optBoolean("demoActive"))
            val mixedPort = initialStatus.optInt("mixedPort")
            assertTrue("Expected live mixedPort > 0: $initialStatus", mixedPort > 0)
            assertTrue(
                "Expected live kernel tun0 interface",
                uiDevice.executeShellCommand("ip addr show").contains("tun0"),
            )

            // 1. Live routing mode hot-switch while TUN is active.
            for (mode in listOf("global", "direct", "rule")) {
                assertTrue("nativeSwitchMode($mode) failed", NativeBridge.nativeSwitchMode(mode))
                val st = JSONObject(NativeBridge.nativeGetStatusJson())
                assertEquals("Expected live mode=$mode: $st", mode, st.optString("mode"))
            }

            // 2. Baseline real data-plane verification: UID-2000 UDP + TCP-over-smoltcp Fake-IP DNS
            //    through kernel tun0 (198.19.255.254:53 -> 198.18.x.x) + DemoCluster HTTP forwarding.
            verifyTunAndProxyDataPlane(
                phase = "baseline",
                mixedPort = mixedPort,
                echoServer = echoServer,
            )

            // 3. DemoCluster live node switching across distinct protocols (SS-2022, AnyTLS v2, VLESS+PQ).
            val switchTargets = listOf(
                "HK-SS2022-Blake3-AES256",
                "LAX-AnyTLS-v2-MuxPool",
                "TYO-VLESS-PQ-Native-0RTT",
            )
            for (nodeName in switchTargets) {
                assertTrue(
                    "nativeSelectProxy('🚀 Proxy', '$nodeName') failed",
                    NativeBridge.nativeSelectProxy("🚀 Proxy", nodeName),
                )
                val switched = pollUntil(timeoutMs = 3_000L) {
                    JSONObject(NativeBridge.nativeGetStatusJson()).optString("effectiveOutbound") == nodeName
                }
                val switchStatus = JSONObject(NativeBridge.nativeGetStatusJson())
                assertTrue(
                    "Expected effectiveOutbound='$nodeName' after live switch: $switchStatus",
                    switched,
                )
                assertStatusRunningAndTunAlive("node-switch-$nodeName", switchStatus)

                val beforeDown = switchStatus.optLong("downTotal")
                val beforeUp = switchStatus.optLong("upTotal")
                val nodeToken = "rustclash-e2e-node-${nodeName.lowercase().replace('-', '_')}"
                verifyHttpForwardingThroughMixedPort(
                    mixedPort = mixedPort,
                    echoServer = echoServer,
                    path = "/node-switch/$nodeName",
                    expectedToken = nodeToken,
                )
                val trafficAdvanced = pollUntil(timeoutMs = 2_000L) {
                    val st = JSONObject(NativeBridge.nativeGetStatusJson())
                    st.optLong("downTotal") > beforeDown || st.optLong("upTotal") > beforeUp
                }
                assertTrue(
                    "Expected traffic counters to advance through selected node '$nodeName': " +
                        "before=($beforeUp/$beforeDown) after=${NativeBridge.nativeGetStatusJson()}",
                    trafficAdvanced,
                )
            }
            Log.i(
                TAG,
                "DemoCluster node switch OK across ${switchTargets.joinToString(" -> ")} " +
                    "(effectiveOutbound=${JSONObject(NativeBridge.nativeGetStatusJson()).optString("effectiveOutbound")})",
            )

            // 4. Real Android Deep Doze + Screen Sleep/Wake recovery with FRESH post-wake TUN data-plane check.
            val forceIdleOut = uiDevice.executeShellCommand("dumpsys deviceidle force-idle")
            uiDevice.executeShellCommand("input keyevent KEYCODE_SLEEP")
            Log.i(TAG, "Entered Deep Doze + screen sleep: ${forceIdleOut.trim()}")
            Thread.sleep(1_500L)

            val unforceOut = uiDevice.executeShellCommand("dumpsys deviceidle unforce")
            uiDevice.executeShellCommand("input keyevent KEYCODE_WAKEUP")
            uiDevice.executeShellCommand("wm dismiss-keyguard")
            uiDevice.executeShellCommand("input keyevent 82")
            Log.i(TAG, "Exited Deep Doze + screen wake: ${unforceOut.trim()}")

            val postWakeRunning = pollUntil(timeoutMs = 8_000L) {
                RustClashVpnService.stateTracker.state == VpnLifecycleState.RUNNING &&
                    JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
            }
            val postDozeStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            Log.i(TAG, "Post-Doze/wake status: $postDozeStatus")
            assertTrue("VPN must remain RUNNING after Doze + screen sleep/wake: $postDozeStatus", postWakeRunning)
            assertStatusRunningAndTunAlive("post-doze-wake", postDozeStatus)
            verifyTunAndProxyDataPlane(
                phase = "post-doze-wake",
                mixedPort = mixedPort,
                echoServer = echoServer,
            )

            // 5. Real Wi-Fi drop/restore (and Wi-Fi -> Cellular intermediate check when cellular is active).
            val wifiWasActiveBeforeDisable = hasPhysicalTransport(NetworkCapabilities.TRANSPORT_WIFI)
            val beforeWifiTransitions = JSONObject(NativeBridge.nativeGetStatusJson()).optLong("networkTransitions")
            uiDevice.executeShellCommand("svc wifi disable")
            pollUntil(timeoutMs = 4_000L, intervalMs = 200L) {
                !hasPhysicalTransport(NetworkCapabilities.TRANSPORT_WIFI)
            }
            Thread.sleep(1_000L)

            if (hasPhysicalTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                !hasPhysicalTransport(NetworkCapabilities.TRANSPORT_WIFI)
            ) {
                val cellStatus = JSONObject(NativeBridge.nativeGetStatusJson())
                Log.i(TAG, "Wi-Fi -> Cellular handoff observed while Wi-Fi disabled: $cellStatus")
                assertStatusRunningAndTunAlive("wifi-to-cellular", cellStatus)
                verifyUid2000FakeIpDnsRoundTrip(phase = "wifi-to-cellular")
            }

            uiDevice.executeShellCommand("svc wifi enable")
            awaitPhysicalNetworkAndVpnRunning(
                phase = "post-wifi-restore",
                preferWifi = wifiWasActiveBeforeDisable,
                timeoutMs = 20_000L,
            )
            if (wifiWasActiveBeforeDisable) {
                pollUntil(timeoutMs = 4_000L) {
                    JSONObject(NativeBridge.nativeGetStatusJson()).optLong("networkTransitions") > beforeWifiTransitions
                }
            }
            val postWifiStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            Log.i(
                TAG,
                "Post Wi-Fi toggle status (wifiBefore=$wifiWasActiveBeforeDisable, " +
                    "transitions=$beforeWifiTransitions->${postWifiStatus.optLong("networkTransitions")}): $postWifiStatus",
            )
            assertStatusRunningAndTunAlive("post-wifi-restore", postWifiStatus)
            if (wifiWasActiveBeforeDisable) {
                assertTrue(
                    "Expected networkTransitions to increment or physical underlying link restored across Wi-Fi drop/restore: " +
                        "before=$beforeWifiTransitions after=$postWifiStatus",
                    postWifiStatus.optLong("networkTransitions") > beforeWifiTransitions ||
                        hasAnyNonVpnInternetNetwork(),
                )
            }
            verifyTunAndProxyDataPlane(
                phase = "post-wifi-restore",
                mixedPort = mixedPort,
                echoServer = echoServer,
            )

            // 6. Real Airplane Mode toggle recovery without manual VPN restart.
            val hadPhysicalBeforeAirplane = hasAnyNonVpnInternetNetwork()
            val beforeAirplaneTransitions = JSONObject(NativeBridge.nativeGetStatusJson()).optLong("networkTransitions")
            uiDevice.executeShellCommand("cmd connectivity airplane-mode enable")
            pollUntil(timeoutMs = 4_000L, intervalMs = 200L) {
                !hasAnyNonVpnInternetNetwork()
            }
            Thread.sleep(1_000L)

            uiDevice.executeShellCommand("cmd connectivity airplane-mode disable")
            // Allow Android radios to re-attach; nudge Wi-Fi if still offline halfway through.
            val restoredQuickly = pollUntil(timeoutMs = 8_000L, intervalMs = 250L) {
                hasAnyNonVpnInternetNetwork() &&
                    RustClashVpnService.stateTracker.state == VpnLifecycleState.RUNNING &&
                    JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
            }
            if (!restoredQuickly) {
                runCatching { uiDevice.executeShellCommand("svc wifi enable") }
                awaitPhysicalNetworkAndVpnRunning(
                    phase = "post-airplane-restore",
                    preferWifi = wifiWasActiveBeforeDisable,
                    timeoutMs = 15_000L,
                )
            }
            if (hadPhysicalBeforeAirplane) {
                pollUntil(timeoutMs = 4_000L) {
                    JSONObject(NativeBridge.nativeGetStatusJson()).optLong("networkTransitions") >
                        beforeAirplaneTransitions
                }
            }
            val postAirplaneStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            Log.i(
                TAG,
                "Post-airplane mode status (transitions=$beforeAirplaneTransitions->" +
                    "${postAirplaneStatus.optLong("networkTransitions")}): $postAirplaneStatus",
            )
            assertStatusRunningAndTunAlive("post-airplane-restore", postAirplaneStatus)
            assertTrue(
                "Expected kernel tun0 interface to survive Airplane Mode toggle without manual VPN restart",
                uiDevice.executeShellCommand("ip addr show").contains("tun0"),
            )
            verifyTunAndProxyDataPlane(
                phase = "post-airplane-restore",
                mixedPort = mixedPort,
                echoServer = echoServer,
            )

            stopVpnAndAwaitDisconnected()
        } finally {
            runCatching { uiDevice.executeShellCommand("cmd connectivity airplane-mode disable") }
            runCatching { uiDevice.executeShellCommand("dumpsys deviceidle unforce") }
            runCatching { uiDevice.executeShellCommand("input keyevent KEYCODE_WAKEUP") }
            runCatching { uiDevice.executeShellCommand("wm dismiss-keyguard") }
            runCatching { uiDevice.executeShellCommand("input keyevent 82") }
            runCatching { uiDevice.executeShellCommand("svc wifi enable") }
            runCatching { pollUntil(timeoutMs = 8_000L, intervalMs = 250L) { hasAnyNonVpnInternetNetwork() } }
            runCatching { stopVpnAndAwaitDisconnected() }
            runCatching { echoServer.close() }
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
    fun subscriptionUpdateFailureRollbackPreservesTrafficAndPersistedConfig() {
        assertTrue(NativeBridge.ensureLoaded())
        val stateDir = targetContext.filesDir.absolutePath

        val workingNodeA = "Rollback-Working-SS"
        val workingNodeB = "Rollback-Backup-Trojan"
        val workingSecret = "rollback-safe-pass-1"
        val workingYaml = """
            mixed-port: 7890
            mode: rule
            hosts:
              $TUN_SYNTHETIC_HTTP_HOST: 127.0.0.1
            dns:
              enable: true
              enhanced-mode: fake-ip
              fake-ip-range: 198.18.0.0/15
            proxies:
              - name: $workingNodeA
                type: ss
                server: 198.51.100.61
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: $workingSecret
                udp: true
              - name: $workingNodeB
                type: trojan
                server: 198.51.100.62
                port: 443
                password: rollback-safe-pass-2
                sni: sg.example.com
                udp: true
            proxy-groups:
              - name: "🚀 Proxy"
                type: select
                proxies:
                  - $workingNodeA
                  - $workingNodeB
                  - DIRECT
            rules:
              - DOMAIN,$TUN_SYNTHETIC_HTTP_HOST,DIRECT
              - IP-CIDR,127.0.0.0/8,DIRECT
              - MATCH,DIRECT
        """.trimIndent() + "\n"

        // Valid YAML syntax that survives lenient subscription sanitization (198.18.0.0/30 parses as Ipv4Net)
        // and Android local-only sanitization, yet deterministically fails ClashConfig::validate() /
        // DnsConfig::parsed_fake_ip_net() because prefix length /30 > /29 is too narrow for Fake-IP allocation.
        val invalidRuntimeYaml = """
            mixed-port: 7890
            mode: rule
            dns:
              enable: true
              enhanced-mode: fake-ip
              fake-ip-range: 198.18.0.0/30
            proxies:
              - name: Broken-Should-Never-Persist
                type: ss
                server: 198.51.100.99
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: broken-never-persist-pass
                udp: true
            proxy-groups:
              - name: "🚀 Proxy"
                type: select
                proxies:
                  - Broken-Should-Never-Persist
                  - DIRECT
            rules:
              - MATCH,DIRECT
        """.trimIndent() + "\n"

        // Valid YAML with a supported proxy alongside an unsupported `wireguard` proxy;
        // opt-in strict_compat=true must reject it while preserving the working profile & disk config.
        val strictIncompatibleYaml = """
            mixed-port: 7890
            mode: rule
            proxies:
              - name: Strict-Should-Never-Persist
                type: ss
                server: 198.51.100.98
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: strict-never-persist-pass
                udp: true
              - name: Unsupported-WG-Node
                type: wireguard
                server: 198.51.100.100
                port: 51820
            proxy-groups:
              - name: "🚀 Proxy"
                type: select
                proxies:
                  - Strict-Should-Never-Persist
                  - Unsupported-WG-Node
                  - DIRECT
            rules:
              - MATCH,DIRECT
        """.trimIndent() + "\n"

        val subMode = AtomicReference("working")
        val subServerRunning = AtomicBoolean(true)
        val subServer = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val subPort = subServer.localPort
        val subServerThread = thread(name = "e2e-rollback-sub") {
            try {
                subServer.soTimeout = 10_000
                while (subServerRunning.get()) {
                    val client = runCatching { subServer.accept() }.getOrNull() ?: continue
                    client.use { sock ->
                        sock.soTimeout = 4_000
                        val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                        var line = reader.readLine()
                        while (!line.isNullOrEmpty()) {
                            line = reader.readLine()
                        }
                        val respBytes = when (subMode.get()) {
                            "working" -> {
                                val bodyBytes = workingYaml.toByteArray(StandardCharsets.UTF_8)
                                (
                                    "HTTP/1.1 200 OK\r\n" +
                                        "Content-Type: text/yaml; charset=utf-8\r\n" +
                                        "Content-Length: ${bodyBytes.size}\r\n" +
                                        "Connection: close\r\n\r\n"
                                    ).toByteArray(StandardCharsets.UTF_8) + bodyBytes
                            }
                            "malformed" -> {
                                val bad = "proxies:\n  - name: [broken-unclosed: {yaml\n"
                                val bodyBytes = bad.toByteArray(StandardCharsets.UTF_8)
                                (
                                    "HTTP/1.1 200 OK\r\n" +
                                        "Content-Type: text/yaml; charset=utf-8\r\n" +
                                        "Content-Length: ${bodyBytes.size}\r\n" +
                                        "Connection: close\r\n\r\n"
                                    ).toByteArray(StandardCharsets.UTF_8) + bodyBytes
                            }
                            "invalid-runtime" -> {
                                val bodyBytes = invalidRuntimeYaml.toByteArray(StandardCharsets.UTF_8)
                                (
                                    "HTTP/1.1 200 OK\r\n" +
                                        "Content-Type: text/yaml; charset=utf-8\r\n" +
                                        "Content-Length: ${bodyBytes.size}\r\n" +
                                        "Connection: close\r\n\r\n"
                                    ).toByteArray(StandardCharsets.UTF_8) + bodyBytes
                            }
                            "strict-incompatible" -> {
                                val bodyBytes = strictIncompatibleYaml.toByteArray(StandardCharsets.UTF_8)
                                (
                                    "HTTP/1.1 200 OK\r\n" +
                                        "Content-Type: text/yaml; charset=utf-8\r\n" +
                                        "Content-Length: ${bodyBytes.size}\r\n" +
                                        "Connection: close\r\n\r\n"
                                    ).toByteArray(StandardCharsets.UTF_8) + bodyBytes
                            }
                            else -> {
                                val errBody = "500 upstream subscription backend error"
                                (
                                    "HTTP/1.1 500 Internal Server Error\r\n" +
                                        "Content-Type: text/plain\r\n" +
                                        "Content-Length: ${errBody.length}\r\n" +
                                        "Connection: close\r\n\r\n$errBody"
                                    ).toByteArray(StandardCharsets.UTF_8)
                            }
                        }
                        sock.getOutputStream().write(respBytes)
                        sock.getOutputStream().flush()
                    }
                }
            } finally {
                runCatching { subServer.close() }
            }
        }

        val prefs = targetContext.getSharedPreferences(
            RustClashVpnService.PREFS_VPN_SETTINGS,
            Context.MODE_PRIVATE,
        )
        val originalDemoMode = prefs.getBoolean(RustClashVpnService.KEY_DEMO_MODE, false)
        val echoServer = LocalHttpEchoServer()
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        var importedProfileId: String? = null
        try {
            val subUrl = "http://127.0.0.1:$subPort/rollback-sub.yaml"
            val importJson = JSONObject(NativeBridge.nativeImportUnifiedPayload(stateDir, subUrl, true, true))
            assertTrue("Initial working subscription import failed: $importJson", importJson.optBoolean("ok"))

            val parsedInitial = UiJsonParsers.parseProfilesSnapshot(
                NativeBridge.nativeGetProfilesSnapshotJson(stateDir),
            )
            assertNotNull("Expected valid profiles snapshot after import", parsedInitial)
            val subId = parsedInitial!!.first
            importedProfileId = subId

            prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, false).commit()
            ensureVpnConsentGranted(scenario)
            startVpnAndAwaitRunning(demoMode = false)

            val st0 = JSONObject(NativeBridge.nativeGetStatusJson())
            assertStatusRunningAndTunAlive("sub-rollback-baseline", st0)
            assertFalse("Expected non-demo VPN for rollback test: $st0", st0.optBoolean("demoActive"))
            val mixedPort = st0.optInt("mixedPort")
            assertTrue("Expected live mixedPort > 0: $st0", mixedPort > 0)

            // 1. Baseline traffic through BOTH real kernel tun0 (Fake-IP DNS + HTTP over tun0->smoltcp->hosts->DIRECT)
            //    and local mixedPort before triggering failed refreshes.
            verifyTunAndProxyDataPlane(
                phase = "sub-baseline",
                mixedPort = mixedPort,
                echoServer = echoServer,
            )
            verifyUid2000TunHttpDirect(
                phase = "sub-baseline",
                echoServer = echoServer,
            )

            // 2. Trigger failed refreshes: malformed YAML, HTTP 500, runtime-invalid DNS fake-ip-range,
            //    strict_compat unsupported proxy rejection, and unreachable server.
            for (failureMode in listOf("malformed", "http-500", "invalid-runtime")) {
                subMode.set(failureMode)
                val refreshRaw = NativeBridge.nativeRefreshProfileJson(stateDir, subId)
                val refreshJson = JSONObject(refreshRaw)
                Log.i(TAG, "Subscription rollback failure [$failureMode] response: $refreshRaw")
                assertFalse(
                    "Expected failed subscription refresh for [$failureMode] to return ok=false: $refreshRaw",
                    refreshJson.optBoolean("ok"),
                )
                if (failureMode == "invalid-runtime") {
                    val errText = refreshJson.optString("error")
                    assertTrue(
                        "Expected invalid-runtime refresh error to report narrow fake-ip-range: $refreshRaw",
                        errText.contains("fake-ip-range", ignoreCase = true) &&
                            errText.contains("too narrow", ignoreCase = true),
                    )
                }
            }

            // Opt-in strict_compat=true must reject unsupported proxy types (wireguard) while preserving active state & disk YAML.
            subMode.set("strict-incompatible")
            val strictRefreshRaw = NativeBridge.nativeRefreshProfileWithStrictJson(stateDir, subId, true)
            val strictRefreshJson = JSONObject(strictRefreshRaw)
            Log.i(TAG, "Subscription rollback failure [strict-incompatible] response: $strictRefreshRaw")
            assertFalse(
                "Expected strict-compat subscription refresh for [strict-incompatible] to return ok=false: $strictRefreshRaw",
                strictRefreshJson.optBoolean("ok"),
            )
            val strictErrText = strictRefreshJson.optString("error")
            assertTrue(
                "Expected strict-compat rejection error to mention strict compatibility and wireguard: $strictRefreshRaw",
                strictErrText.contains("Strict compatibility mode rejected", ignoreCase = true) &&
                    strictErrText.contains("wireguard", ignoreCase = true),
            )

            // Close mock server to verify immediate ECONNREFUSED unreachable refresh failure as well.
            subServerRunning.set(false)
            runCatching { subServer.close() }
            subServerThread.join(2_000L)
            val unreachableRaw = NativeBridge.nativeRefreshProfileJson(stateDir, subId)
            val unreachableJson = JSONObject(unreachableRaw)
            Log.i(TAG, "Subscription rollback failure [unreachable] response: $unreachableRaw")
            assertFalse(
                "Expected unreachable subscription refresh to return ok=false: $unreachableRaw",
                unreachableJson.optBoolean("ok"),
            )

            // 3. Immediately verify VPN is still running AND serves real live traffic over tun0 + mixedPort.
            val postFailStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            assertStatusRunningAndTunAlive("sub-post-failure", postFailStatus)
            assertFalse("Expected non-demo VPN after rollback: $postFailStatus", postFailStatus.optBoolean("demoActive"))
            verifyTunAndProxyDataPlane(
                phase = "sub-post-failure",
                mixedPort = mixedPort,
                echoServer = echoServer,
            )
            verifyUid2000TunHttpDirect(
                phase = "sub-post-failure",
                echoServer = echoServer,
            )

            // 4. Inspect persisted profile list, persisted active YAML on disk, and node snapshot.
            val postProfilesRaw = NativeBridge.nativeGetProfilesSnapshotJson(stateDir)
            val parsedPost = UiJsonParsers.parseProfilesSnapshot(postProfilesRaw)
            assertNotNull("Expected valid profiles snapshot after failed refreshes: $postProfilesRaw", parsedPost)
            assertEquals("Active profile ID must remain unchanged after failed refreshes", subId, parsedPost!!.first)
            assertTrue(
                "Expected active profile '$subId' to remain listed in $postProfilesRaw",
                parsedPost.second.any { it.id == subId },
            )

            val persistedYamlJson = JSONObject(NativeBridge.nativeGetActiveYamlJson(stateDir))
            assertTrue("nativeGetActiveYamlJson failed after rollback: $persistedYamlJson", persistedYamlJson.optBoolean("ok"))
            val persistedYaml = persistedYamlJson.optString("yaml")
            assertTrue("Persisted YAML must still contain $workingNodeA", persistedYaml.contains(workingNodeA))
            assertTrue("Persisted YAML must still contain $workingNodeB", persistedYaml.contains(workingNodeB))
            assertTrue(
                "Persisted YAML must still contain static hosts entry $TUN_SYNTHETIC_HTTP_HOST",
                persistedYaml.contains(TUN_SYNTHETIC_HTTP_HOST),
            )
            assertFalse(
                "Failed refresh payload must NEVER overwrite persisted YAML",
                persistedYaml.contains("Broken-Should-Never-Persist") ||
                    persistedYaml.contains("Strict-Should-Never-Persist") ||
                    persistedYaml.contains("Unsupported-WG-Node") ||
                    persistedYaml.contains("broken-unclosed"),
            )
            assertFalse(
                "Redacted active YAML must NEVER leak raw proxy password",
                persistedYaml.contains(workingSecret),
            )

            val postNodesSnap = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            assertTrue("Node snapshot must still contain $workingNodeA", postNodesSnap.contains(workingNodeA))
            assertTrue("Node snapshot must still contain $workingNodeB", postNodesSnap.contains(workingNodeB))
            assertFalse(
                "Node snapshot must not contain rejected nodes",
                postNodesSnap.contains("Broken-Should-Never-Persist") ||
                    postNodesSnap.contains("Strict-Should-Never-Persist") ||
                    postNodesSnap.contains("Unsupported-WG-Node"),
            )

            // 5. Cold VPN restart from persisted disk config proves disk YAML & index were never corrupted.
            stopVpnAndAwaitDisconnected()
            startVpnAndAwaitRunning(demoMode = false)
            val restartedStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            assertStatusRunningAndTunAlive("sub-cold-restart", restartedStatus)
            val restartedMixedPort = restartedStatus.optInt("mixedPort")
            assertTrue("Expected live mixedPort > 0 after cold restart: $restartedStatus", restartedMixedPort > 0)
            verifyTunAndProxyDataPlane(
                phase = "sub-cold-restart",
                mixedPort = restartedMixedPort,
                echoServer = echoServer,
            )
            verifyUid2000TunHttpDirect(
                phase = "sub-cold-restart",
                echoServer = echoServer,
            )
            Log.i(TAG, "Subscription rollback persistence verified (live + persisted YAML + cold restart OK)")

            stopVpnAndAwaitDisconnected()
        } finally {
            subServerRunning.set(false)
            runCatching { subServer.close() }
            runCatching { subServerThread.join(2_000L) }
            runCatching { stopVpnAndAwaitDisconnected() }
            runCatching { echoServer.close() }
            importedProfileId?.let { id ->
                if (id != "default" && id != "starter-default") {
                    runCatching { NativeBridge.nativeDeleteProfileJson(stateDir, id) }
                }
            }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, workingNodeA) }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, workingNodeB) }
            prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, originalDemoMode).commit()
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

    private fun assertStatusRunningAndTunAlive(label: String, status: JSONObject) {
        assertTrue("Expected running=true ($label): $status", status.optBoolean("running", false))
        if (status.has("tunAlive") && !status.isNull("tunAlive")) {
            assertTrue("Expected tunAlive=true ($label): $status", status.optBoolean("tunAlive", false))
        }
    }

    private fun verifyTunAndProxyDataPlane(
        phase: String,
        mixedPort: Int,
        echoServer: LocalHttpEchoServer,
    ) {
        val dnsSummary = verifyUid2000FakeIpDnsRoundTrip(phase = phase)

        val beforeProxyStatus = JSONObject(NativeBridge.nativeGetStatusJson())
        val beforeUp = beforeProxyStatus.optLong("upTotal")
        val beforeDown = beforeProxyStatus.optLong("downTotal")
        val token = "rustclash-e2e-${phase.replace('-', '_')}"
        verifyHttpForwardingThroughMixedPort(
            mixedPort = mixedPort,
            echoServer = echoServer,
            path = "/probe/$phase",
            expectedToken = token,
        )
        val proxyBytesAdvanced = pollUntil(timeoutMs = 2_000L) {
            val st = JSONObject(NativeBridge.nativeGetStatusJson())
            st.optLong("downTotal") > beforeDown || st.optLong("upTotal") > beforeUp
        }
        val afterStatus = JSONObject(NativeBridge.nativeGetStatusJson())
        assertTrue(
            "Expected proxy byte counters to advance ($phase): before=($beforeUp/$beforeDown) after=$afterStatus",
            proxyBytesAdvanced,
        )
        assertStatusRunningAndTunAlive(phase, afterStatus)
        Log.i(
            TAG,
            "TUN data-plane [$phase] OK: $dnsSummary outbound=${afterStatus.optString("effectiveOutbound")} " +
                "bytes=($beforeUp/$beforeDown)->(${afterStatus.optLong("upTotal")}/${afterStatus.optLong("downTotal")})",
        )
    }

    private fun verifyUid2000FakeIpDnsRoundTrip(phase: String): String {
        val safePhase = phase.lowercase().replace(Regex("[^a-z0-9-]"), "-")
        var lastError: String? = null

        for (attempt in 1..3) {
            val beforeStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            val beforeRx = beforeStatus.optLong("tunRxPackets")
            val beforeTx = beforeStatus.optLong("tunTxPackets")
            val beforeFakeIps = beforeStatus.optInt("fakeIpEntries")

            val stamp = System.nanoTime() and 0xFFFFF
            val udpDomain = "e2e-$safePhase-udp-$attempt-$stamp.rustclash.test"
            val tcpDomain = "e2e-$safePhase-tcp-$attempt-$stamp.rustclash.test"

            val udpRes = runUid2000Probe("udp-dns", TUN_DNS_IP, TUN_DNS_PORT.toString(), udpDomain, "3500")
            if (!udpRes.ok) {
                lastError = "attempt $attempt UDP DNS probe failed: ${udpRes.rawOutput}"
                Thread.sleep(600L)
                continue
            }
            val tcpRes = runUid2000Probe("tcp-dns", TUN_DNS_IP, TUN_DNS_PORT.toString(), tcpDomain, "3500")
            if (!tcpRes.ok) {
                lastError = "attempt $attempt TCP DNS probe failed: ${tcpRes.rawOutput}"
                Thread.sleep(600L)
                continue
            }

            assertEquals("UDP TUN probe must execute as UID-2000 (shell): ${udpRes.rawOutput}", UID_SHELL, udpRes.uid)
            assertEquals("TCP TUN probe must execute as UID-2000 (shell): ${tcpRes.rawOutput}", UID_SHELL, tcpRes.uid)
            assertNotEquals(
                "TUN probe UID must differ from excluded app UID",
                targetContext.applicationInfo.uid,
                udpRes.uid,
            )
            assertEquals("Expected DNS RCODE=0 on UDP Fake-IP query: ${udpRes.rawOutput}", 0, udpRes.rcode)
            assertEquals("Expected DNS RCODE=0 on TCP Fake-IP query: ${tcpRes.rawOutput}", 0, tcpRes.rcode)

            val udpIp = udpRes.ip.orEmpty()
            val tcpIp = tcpRes.ip.orEmpty()
            assertTrue("Expected Fake-IP in 198.18.0.0/15 for UDP query ($udpDomain), got '$udpIp'", isValidFakeIpv4(udpIp))
            assertTrue("Expected Fake-IP in 198.18.0.0/15 for TCP query ($tcpDomain), got '$tcpIp'", isValidFakeIpv4(tcpIp))
            assertNotEquals("Distinct domains must allocate distinct Fake-IPs: udp=$udpIp tcp=$tcpIp", udpIp, tcpIp)

            val countersAdvanced = pollUntil(timeoutMs = 4_000L) {
                val st = JSONObject(NativeBridge.nativeGetStatusJson())
                st.optLong("tunRxPackets") > beforeRx &&
                    st.optLong("tunTxPackets") > beforeTx &&
                    st.optInt("fakeIpEntries") >= beforeFakeIps + 2
            }
            val afterStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            assertStatusRunningAndTunAlive("$phase-dns", afterStatus)
            assertTrue(
                "Expected tunRxPackets, tunTxPackets, and fakeIpEntries (+2) to advance ($phase): " +
                    "before=(rx=$beforeRx tx=$beforeTx fakeIps=$beforeFakeIps) after=$afterStatus",
                countersAdvanced,
            )
            return "uid=2000 udpFakeIp=$udpIp tcpFakeIp=$tcpIp " +
                "rx=$beforeRx->${afterStatus.optLong("tunRxPackets")} " +
                "tx=$beforeTx->${afterStatus.optLong("tunTxPackets")} " +
                "fakeIps=$beforeFakeIps->${afterStatus.optInt("fakeIpEntries")}"
        }

        throw AssertionError("UID-2000 TUN UDP+TCP Fake-IP DNS check failed ($phase): $lastError")
    }

    private fun verifyUid2000TunHttpDirect(
        phase: String,
        echoServer: LocalHttpEchoServer,
    ) {
        val token = "rustclash-tun-http-${phase.replace('-', '_')}"
        val reqPath = "/tun-http-$phase"
        var lastError: String? = null

        for (attempt in 1..2) {
            val beforeStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            val beforeRx = beforeStatus.optLong("tunRxPackets")
            val beforeTx = beforeStatus.optLong("tunTxPackets")
            val beforeHits = echoServer.hits()
            echoServer.setToken(token)

            val res = runUid2000Probe(
                "tcp-http",
                TUN_SYNTHETIC_HTTP_FAKE_IP,
                echoServer.port.toString(),
                "$TUN_SYNTHETIC_HTTP_HOST:${echoServer.port}",
                reqPath,
                "4000",
            )
            if (!res.ok || res.statusCode != 200 || !res.body.contains(token)) {
                lastError = "attempt $attempt TUN HTTP probe failed: ${res.rawOutput}"
                Thread.sleep(500L)
                continue
            }

            assertEquals("TUN HTTP probe must execute as UID-2000: ${res.rawOutput}", UID_SHELL, res.uid)
            assertNotEquals(
                "TUN HTTP probe UID must differ from excluded app UID",
                targetContext.applicationInfo.uid,
                res.uid,
            )
            assertTrue("Expected echo server hit count to advance ($phase)", echoServer.hits() > beforeHits)
            val packetsAdvanced = pollUntil(timeoutMs = 3_000L) {
                val st = JSONObject(NativeBridge.nativeGetStatusJson())
                st.optLong("tunRxPackets") > beforeRx && st.optLong("tunTxPackets") > beforeTx
            }
            val afterStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            assertStatusRunningAndTunAlive("$phase-tun-http", afterStatus)
            assertTrue(
                "Expected tunRxPackets & tunTxPackets to advance on real TUN HTTP ($phase): " +
                    "before=($beforeRx/$beforeTx) after=$afterStatus",
                packetsAdvanced,
            )
            Log.i(
                TAG,
                "TUN HTTP [$phase] OK: uid=${res.uid} target=$TUN_SYNTHETIC_HTTP_FAKE_IP:${echoServer.port} " +
                    "host=$TUN_SYNTHETIC_HTTP_HOST status=${res.statusCode} " +
                    "rx=$beforeRx->${afterStatus.optLong("tunRxPackets")} " +
                    "tx=$beforeTx->${afterStatus.optLong("tunTxPackets")}",
            )
            return
        }

        throw AssertionError("UID-2000 TUN HTTP check failed ($phase): $lastError")
    }

    private fun verifyHttpForwardingThroughMixedPort(
        mixedPort: Int,
        echoServer: LocalHttpEchoServer,
        path: String,
        expectedToken: String,
    ) {
        val beforeHits = echoServer.hits()
        echoServer.setToken(expectedToken)
        Socket("127.0.0.1", mixedPort).use { sock ->
            sock.soTimeout = 8_000
            val req = "GET http://127.0.0.1:${echoServer.port}$path HTTP/1.1\r\n" +
                "Host: 127.0.0.1:${echoServer.port}\r\n" +
                "Connection: close\r\n\r\n"
            sock.getOutputStream().write(req.toByteArray(StandardCharsets.UTF_8))
            sock.getOutputStream().flush()
            val response = sock.getInputStream().bufferedReader(StandardCharsets.UTF_8).readText()
            assertTrue("Expected HTTP 200 through mixedPort ($path), got:\n$response", response.contains("200 OK"))
            assertTrue(
                "Expected echoed payload '$expectedToken' through mixedPort ($path), got:\n$response",
                response.contains(expectedToken),
            )
        }
        assertTrue(
            "Expected local echo server to handle live request for $path",
            echoServer.hits() > beforeHits,
        )
    }

    private fun buildUid2000Classpath(): String {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val paths = linkedSetOf<String>()
        instrumentation.context.applicationInfo.sourceDir?.takeIf { it.isNotBlank() }?.let { paths.add(it) }
        instrumentation.context.applicationInfo.splitSourceDirs?.filter { it.isNotBlank() }?.let { paths.addAll(it) }
        targetContext.applicationInfo.sourceDir?.takeIf { it.isNotBlank() }?.let { paths.add(it) }
        targetContext.applicationInfo.splitSourceDirs?.filter { it.isNotBlank() }?.let { paths.addAll(it) }
        assertTrue("Expected non-empty APK classpath for UID-2000 app_process probe", paths.isNotEmpty())
        return paths.joinToString(":")
    }

    private fun runUid2000Probe(vararg args: String): Uid2000ProbeResult {
        val cp = buildUid2000Classpath()
        val cmd = buildList {
            add("/system/bin/env")
            add("CLASSPATH=$cp")
            add("/system/bin/app_process")
            add("/system/bin")
            add(Uid2000TunProbe::class.java.name)
            addAll(args)
        }.joinToString(" ")
        val rawOutput = uiDevice.executeShellCommand(cmd)
        val lines = rawOutput.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val okLine = lines.firstOrNull { it.startsWith("TUN_PROBE_OK ") }
        if (okLine == null) {
            return Uid2000ProbeResult(ok = false, rawOutput = rawOutput)
        }

        val payload = okLine.removePrefix("TUN_PROBE_OK ")
        val bodyIdx = payload.indexOf(" body=")
        val head = if (bodyIdx >= 0) payload.substring(0, bodyIdx) else payload
        val body = if (bodyIdx >= 0) payload.substring(bodyIdx + " body=".length) else ""
        val kv = HashMap<String, String>()
        for (tok in head.split(' ')) {
            val eq = tok.indexOf('=')
            if (eq > 0) {
                kv[tok.substring(0, eq)] = tok.substring(eq + 1)
            }
        }
        return Uid2000ProbeResult(
            ok = true,
            uid = kv["uid"]?.toIntOrNull() ?: -1,
            ip = kv["ip"],
            rcode = kv["rcode"]?.toIntOrNull() ?: -1,
            statusCode = kv["status"]?.toIntOrNull() ?: -1,
            body = body,
            rawOutput = rawOutput,
        )
    }

    private fun isValidFakeIpv4(ip: String): Boolean {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return false
        val octets = parts.map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        if (octets[0] != 198 || (octets[1] != 18 && octets[1] != 19)) return false
        // Exclude network (.0), TUN gateway (.1), TUN DNS (.255.254), and broadcast (.255.255).
        if (octets[1] == 18 && octets[2] == 0 && octets[3] <= 1) return false
        if (octets[1] == 19 && octets[2] == 255 && octets[3] >= 254) return false
        return true
    }

    private fun hasAnyNonVpnInternetNetwork(): Boolean {
        val cm = targetContext.getSystemService(ConnectivityManager::class.java) ?: return false
        @Suppress("DEPRECATION")
        val nets = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
        return nets.any { net ->
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: return@any false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
    }

    private fun hasPhysicalTransport(transport: Int): Boolean {
        val cm = targetContext.getSystemService(ConnectivityManager::class.java) ?: return false
        @Suppress("DEPRECATION")
        val nets = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
        return nets.any { net ->
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: return@any false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasTransport(transport)
        }
    }

    private fun awaitPhysicalNetworkAndVpnRunning(
        phase: String,
        preferWifi: Boolean,
        timeoutMs: Long,
    ) {
        if (preferWifi) {
            pollUntil(timeoutMs = (timeoutMs * 2) / 3, intervalMs = 250L) {
                hasPhysicalTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    RustClashVpnService.stateTracker.state == VpnLifecycleState.RUNNING &&
                    JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
            }
        }
        val restored = pollUntil(timeoutMs = timeoutMs, intervalMs = 250L) {
            hasAnyNonVpnInternetNetwork() &&
                RustClashVpnService.stateTracker.state == VpnLifecycleState.RUNNING &&
                JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
        }
        assertTrue(
            "Timed out waiting for physical network + RUNNING VPN ($phase): " +
                "state=${RustClashVpnService.stateTracker.state}, " +
                "hasPhysical=${hasAnyNonVpnInternetNetwork()}, " +
                "status=${NativeBridge.nativeGetStatusJson()}",
            restored,
        )
    }

    private data class Uid2000ProbeResult(
        val ok: Boolean,
        val uid: Int = -1,
        val ip: String? = null,
        val rcode: Int = -1,
        val statusCode: Int = -1,
        val body: String = "",
        val rawOutput: String = "",
    )

    private class LocalHttpEchoServer : Closeable {
        private val running = AtomicBoolean(true)
        private val hitCounter = AtomicInteger(0)
        private val tokenRef = AtomicReference("rustclash-e2e-ok")
        private val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val port: Int = server.localPort
        private val worker: Thread = thread(name = "e2e-local-echo", isDaemon = true) {
            try {
                server.soTimeout = 10_000
                while (running.get()) {
                    val client = runCatching { server.accept() }.getOrNull() ?: continue
                    client.use { sock ->
                        runCatching {
                            sock.soTimeout = 3_000
                            val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                            val reqLine = reader.readLine().orEmpty()
                            var line = reader.readLine()
                            while (!line.isNullOrEmpty()) {
                                line = reader.readLine()
                            }
                            val reqPath = reqLine.split(' ').getOrNull(1).orEmpty()
                            hitCounter.incrementAndGet()
                            val body = "${tokenRef.get()}|path=$reqPath"
                            val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
                            val resp = "HTTP/1.1 200 OK\r\n" +
                                "Content-Type: text/plain; charset=utf-8\r\n" +
                                "Content-Length: ${bodyBytes.size}\r\n" +
                                "Connection: close\r\n\r\n"
                            sock.getOutputStream().write(resp.toByteArray(StandardCharsets.UTF_8))
                            sock.getOutputStream().write(bodyBytes)
                            sock.getOutputStream().flush()
                        }
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }

        fun setToken(token: String) {
            tokenRef.set(token)
        }

        fun hits(): Int = hitCounter.get()

        override fun close() {
            running.set(false)
            runCatching { server.close() }
            runCatching { worker.join(2_000L) }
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

/**
 * Standalone UID-2000 (`shell`) data-plane probe invoked via `/system/bin/env CLASSPATH=... /system/bin/app_process`.
 *
 * Because `PerAppVpnPolicy` excludes RustClash's own app UID from `tun0` to prevent VPN routing loops,
 * sockets opened directly inside the instrumentation test process bypass `tun0`. Running this minimal
 * pure-JDK/ART CLI under `UiDevice.executeShellCommand(...)` guarantees real UID-2000 sockets routed by
 * Android `netd` into kernel `tun0` -> `fd_bridge` -> `smoltcp` -> `FakeIpDnsEngine` / `Router` across
 * AOSP API 33–35 without relying on `toybox nc`, shell quoting, or external internet connectivity.
 */
object Uid2000TunProbe {
    @JvmStatic
    fun main(args: Array<String>) {
        val uid = runCatching { Process.myUid() }.getOrDefault(-1)
        try {
            if (args.isEmpty()) {
                println("TUN_PROBE_ERR mode=usage uid=$uid error=missing mode")
                System.out.flush()
                return
            }
            when (args[0]) {
                "udp-dns" -> {
                    require(args.size >= 5) { "usage: udp-dns <dnsIp> <port> <domain> <timeoutMs>" }
                    val dnsIp = args[1]
                    val port = args[2].toInt()
                    val domain = args[3]
                    val timeoutMs = args[4].toInt()
                    val txId = ((System.nanoTime() xor domain.hashCode().toLong()) and 0xFFFFL).toInt().let {
                        if (it == 0) 0x1A2B else it
                    }
                    val query = buildDnsAQuery(txId, domain)
                    val target = InetAddress.getByAddress(parseIpv4Bytes(dnsIp))
                    DatagramSocket().use { sock ->
                        sock.soTimeout = timeoutMs
                        sock.send(DatagramPacket(query, query.size, target, port))
                        val rxBuf = ByteArray(1500)
                        val rxPkt = DatagramPacket(rxBuf, rxBuf.size)
                        sock.receive(rxPkt)
                        val (rcode, ip) = parseDnsAResponse(rxBuf, rxPkt.length, txId)
                        if (ip == null) {
                            println("TUN_PROBE_ERR mode=udp-dns uid=$uid rcode=$rcode error=no A record")
                        } else {
                            println(
                                "TUN_PROBE_OK mode=udp-dns uid=$uid domain=$domain ip=$ip " +
                                    "rcode=$rcode bytes=${rxPkt.length}",
                            )
                        }
                    }
                }
                "tcp-dns" -> {
                    require(args.size >= 5) { "usage: tcp-dns <dnsIp> <port> <domain> <timeoutMs>" }
                    val dnsIp = args[1]
                    val port = args[2].toInt()
                    val domain = args[3]
                    val timeoutMs = args[4].toInt()
                    val txId = ((System.nanoTime() xor domain.hashCode().toLong()) and 0xFFFFL).toInt().let {
                        if (it == 0) 0x2B3C else it
                    }
                    val query = buildDnsAQuery(txId, domain)
                    val target = InetAddress.getByAddress(parseIpv4Bytes(dnsIp))
                    Socket().use { sock ->
                        sock.connect(InetSocketAddress(target, port), timeoutMs)
                        sock.soTimeout = timeoutMs
                        sock.tcpNoDelay = true
                        val out = DataOutputStream(sock.getOutputStream())
                        out.writeShort(query.size)
                        out.write(query)
                        out.flush()

                        val input = DataInputStream(sock.getInputStream())
                        val respLen = input.readUnsignedShort()
                        require(respLen in 12..16384) { "invalid TCP DNS response length $respLen" }
                        val rxBuf = ByteArray(respLen)
                        input.readFully(rxBuf)
                        val (rcode, ip) = parseDnsAResponse(rxBuf, respLen, txId)
                        if (ip == null) {
                            println("TUN_PROBE_ERR mode=tcp-dns uid=$uid rcode=$rcode error=no A record")
                        } else {
                            println(
                                "TUN_PROBE_OK mode=tcp-dns uid=$uid domain=$domain ip=$ip " +
                                    "rcode=$rcode bytes=$respLen",
                            )
                        }
                    }
                }
                "tcp-http" -> {
                    require(args.size >= 6) { "usage: tcp-http <targetIp> <port> <hostHeader> <path> <timeoutMs>" }
                    val targetIp = args[1]
                    val port = args[2].toInt()
                    val hostHeader = args[3]
                    val path = args[4]
                    val timeoutMs = args[5].toInt()
                    val target = InetAddress.getByAddress(parseIpv4Bytes(targetIp))
                    Socket().use { sock ->
                        sock.connect(InetSocketAddress(target, port), timeoutMs)
                        sock.soTimeout = timeoutMs
                        sock.tcpNoDelay = true
                        val req = "GET $path HTTP/1.1\r\n" +
                            "Host: $hostHeader\r\n" +
                            "Connection: close\r\n\r\n"
                        sock.getOutputStream().write(req.toByteArray(StandardCharsets.UTF_8))
                        sock.getOutputStream().flush()

                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        val input = sock.getInputStream()
                        while (out.size() < 65_536) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                        }
                        val raw = out.toString(StandardCharsets.UTF_8.name())
                        val headerEnd = raw.indexOf("\r\n\r\n")
                        val statusLine = raw.substringBefore("\r\n").trim()
                        val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: -1
                        val body = if (headerEnd >= 0) {
                            raw.substring(headerEnd + 4)
                        } else {
                            ""
                        }.replace('\r', ' ').replace('\n', ' ').trim().take(256)
                        println(
                            "TUN_PROBE_OK mode=tcp-http uid=$uid status=$statusCode " +
                                "bytes=${out.size()} body=$body",
                        )
                    }
                }
                else -> {
                    println("TUN_PROBE_ERR mode=${args[0]} uid=$uid error=unknown mode")
                }
            }
        } catch (t: Throwable) {
            val safeMsg = (t.message ?: t.javaClass.simpleName).replace('\r', ' ').replace('\n', ' ')
            println("TUN_PROBE_ERR mode=${args.firstOrNull() ?: "unknown"} uid=$uid error=${t.javaClass.simpleName}: $safeMsg")
        } finally {
            System.out.flush()
        }
    }

    private fun parseIpv4Bytes(ip: String): ByteArray {
        val parts = ip.trim().split('.')
        require(parts.size == 4) { "invalid IPv4 literal: $ip" }
        return ByteArray(4) { idx ->
            val v = parts[idx].toInt()
            require(v in 0..255) { "invalid IPv4 octet: $ip" }
            v.toByte()
        }
    }

    private fun buildDnsAQuery(txId: Int, domain: String): ByteArray {
        val out = ByteArrayOutputStream(64)
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // RD = 1
        out.write(0x00)
        out.write(0x00)
        out.write(0x01) // QDCOUNT = 1
        out.write(0x00)
        out.write(0x00) // ANCOUNT = 0
        out.write(0x00)
        out.write(0x00) // NSCOUNT = 0
        out.write(0x00)
        out.write(0x00) // ARCOUNT = 0
        for (label in domain.trim().trimEnd('.').split('.')) {
            if (label.isEmpty()) continue
            val bytes = label.toByteArray(StandardCharsets.US_ASCII)
            require(bytes.size in 1..63) { "invalid DNS label: $label" }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00) // Root label
        out.write(0x00)
        out.write(0x01) // QTYPE = A
        out.write(0x00)
        out.write(0x01) // QCLASS = IN
        return out.toByteArray()
    }

    private fun parseDnsAResponse(buf: ByteArray, len: Int, expectedTxId: Int): Pair<Int, String?> {
        require(len >= 12) { "DNS response too short ($len bytes)" }
        val rxTxId = u16(buf, 0)
        require(rxTxId == expectedTxId) { "DNS txId mismatch: expected=$expectedTxId actual=$rxTxId" }
        val flags = u16(buf, 2)
        require((flags and 0x8000) != 0) { "DNS packet is not a response (flags=0x${flags.toString(16)})" }
        val rcode = flags and 0x000F
        val qdCount = u16(buf, 4)
        val anCount = u16(buf, 6)

        var offset = 12
        repeat(qdCount) {
            offset = skipDnsName(buf, len, offset)
            require(offset + 4 <= len) { "truncated DNS question" }
            offset += 4
        }
        repeat(anCount) {
            offset = skipDnsName(buf, len, offset)
            require(offset + 10 <= len) { "truncated DNS answer header" }
            val rrType = u16(buf, offset)
            val rrClass = u16(buf, offset + 2)
            val rdLen = u16(buf, offset + 8)
            val rdataStart = offset + 10
            require(rdataStart + rdLen <= len) { "truncated DNS answer rdata" }
            if (rrType == 1 && rrClass == 1 && rdLen == 4) {
                val ip = "${buf[rdataStart].toInt() and 0xFF}." +
                    "${buf[rdataStart + 1].toInt() and 0xFF}." +
                    "${buf[rdataStart + 2].toInt() and 0xFF}." +
                    "${buf[rdataStart + 3].toInt() and 0xFF}"
                return rcode to ip
            }
            offset = rdataStart + rdLen
        }
        return rcode to null
    }

    private fun skipDnsName(buf: ByteArray, len: Int, start: Int): Int {
        var pos = start
        var steps = 0
        while (pos < len && steps < 128) {
            steps++
            val b = buf[pos].toInt() and 0xFF
            if (b == 0) {
                return pos + 1
            }
            if ((b and 0xC0) == 0xC0) {
                require(pos + 2 <= len) { "truncated DNS compression pointer" }
                return pos + 2
            }
            pos += 1 + b
            require(pos <= len) { "truncated DNS label" }
        }
        throw IllegalArgumentException("malformed DNS name at offset $start")
    }

    private fun u16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
}

