package io.github.rustclashlabs.rustclash

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.util.Base64
import android.util.Log
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import io.github.rustclashlabs.rustclash.ui.model.UiJsonParsers
import io.github.rustclashlabs.rustclash.vpn.NativeBridge
import io.github.rustclashlabs.rustclash.vpn.NodeImportSupport
import io.github.rustclashlabs.rustclash.vpn.RustClashVpnService
import io.github.rustclashlabs.rustclash.vpn.VpnLifecycleState
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
import kotlin.concurrent.thread

/**
 * Adversarial & chaos E2E suite actively hunting Android-only concurrency, resource-leak,
 * hot-reload, and security bugs on real KVM-accelerated Android Emulators (API 33 / 34 / 35):
 *
 * 1. Rapid mid-STARTING VPN toggle spam + 5 consecutive start/stop cycles (including Android
 *    12-15 `stopService()` `onDestroy()` fallback) with hard `/proc/self/fd`, `/proc/self/task`,
 *    zombie `tun0`, and zombie foreground notification assertions.
 * 2. Destructive live config mutations while non-demo VPN is actively running (broken YAML save,
 *    invalid custom rules, live deletion of active/final node & profile, plus redaction checks
 *    across live YAML export, debug snapshot, and diagnostics).
 * 3. Hostile / malformed subscription HTTP responses (HTTP 500 with embedded secret, empty body,
 *    garbage payload, 302 redirect to cleartext `http://`), malformed proxy URIs, and hostile
 *    `clash://` deep-link UI confirmation & Cancel flow verifying zero secret leakage and
 *    preserved baseline config.
 */
@RunWith(AndroidJUnit4::class)
class EmulatorChaosAndSecurityE2eTest {

    companion object {
        private const val TAG = "RustClashChaosE2E"
        private const val VPN_CONSENT_REQ_CODE = 9914
        private const val VPN_NOTIFICATION_ID = 19818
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
    fun rapidVpnStartStopToggleSpamAndFdThreadLeakCheck() {
        assertTrue(NativeBridge.ensureLoaded())
        val prefs = targetContext.getSharedPreferences(
            RustClashVpnService.PREFS_VPN_SETTINGS,
            Context.MODE_PRIVATE,
        )
        val originalDemoMode = prefs.getBoolean(RustClashVpnService.KEY_DEMO_MODE, false)
        prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, true).commit()

        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            ensureVpnConsentGranted(scenario)

            // Phase A: Rapid mid-STARTING start/stop race spam (exercises superseded epochs,
            // detachFd/adoptFd abort cleanup, FGS 5s budget, and shared rc-net-cb Looper).
            val startIntent = Intent(targetContext, RustClashVpnService::class.java).apply {
                action = RustClashVpnService.ACTION_START_VPN
                putExtra(RustClashVpnService.EXTRA_DEMO_MODE, true)
            }
            val stopIntent = Intent(targetContext, RustClashVpnService::class.java).apply {
                action = RustClashVpnService.ACTION_STOP_VPN
            }

            assertTrue(RustClashVpnService.safeStartVpnForegroundService(targetContext, startIntent))
            Thread.sleep(60L)
            RustClashVpnService.safeRequestStopVpn(targetContext, stopIntent)
            Thread.sleep(40L)
            assertTrue(RustClashVpnService.safeStartVpnForegroundService(targetContext, startIntent))
            Thread.sleep(80L)
            RustClashVpnService.safeRequestStopVpn(targetContext, stopIntent)
            Thread.sleep(50L)
            assertTrue(RustClashVpnService.safeStartVpnForegroundService(targetContext, startIntent))

            val spamSettledRunning = pollUntil(timeoutMs = 15_000L) {
                RustClashVpnService.stateTracker.state == VpnLifecycleState.RUNNING &&
                    JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
            }
            assertTrue(
                "Final START after rapid toggle spam must reach RUNNING (state=${RustClashVpnService.stateTracker.state}, " +
                    "lastError=${RustClashVpnService.stateTracker.lastError}, status=${NativeBridge.nativeGetStatusJson()})",
                spamSettledRunning,
            )
            assertTrue(
                "Expected live tun0 after rapid toggle spam",
                uiDevice.executeShellCommand("ip addr show").contains("tun0"),
            )

            // Complete warmup teardown before capturing steady-state FD & thread baselines.
            stopVpnAndAwaitDisconnected()
            Thread.sleep(1_000L)

            val fdsBaseline = countOpenFds()
            val threadsBaseline = countProcTasks()
            Log.i(TAG, "Steady-state baseline after warmup: fds=$fdsBaseline threads=$threadsBaseline")
            assertTrue("Expected positive /proc/self/fd count, got $fdsBaseline", fdsBaseline > 0)
            assertTrue("Expected positive /proc/self/task count, got $threadsBaseline", threadsBaseline > 0)

            // Phase B: 5 full connect -> verify tun0 -> disconnect cycles.
            // Cycle 5 simulates Android 12-15 BackgroundServiceStartNotAllowedException on startService(ACTION_STOP_VPN)
            // against a REAL bound VpnService + live tun0, exercising the in-process teardown fallback.
            for (cycle in 1..5) {
                startVpnAndAwaitRunning(demoMode = true)
                val ifaces = uiDevice.executeShellCommand("ip addr show")
                assertTrue("Cycle $cycle: expected tun0 while VPN running", ifaces.contains("tun0"))
                if (cycle < 5) {
                    stopVpnAndAwaitDisconnected()
                } else {
                    val stopServiceIntent = Intent(targetContext, RustClashVpnService::class.java)
                    val fallbackDispatched = RustClashVpnService.safeRequestStopVpnInternal(
                        startStopIntent = {
                            throw IllegalStateException("Simulated Android 12-15 BackgroundServiceStartNotAllowedException")
                        },
                        stopServiceFallback = { targetContext.stopService(stopServiceIntent) },
                        inProcessStopFallback = { RustClashVpnService.requestStopInProcessIfAlive() },
                    )
                    assertTrue("Cycle 5 background stop fallback must dispatch", fallbackDispatched)
                    val stoppedViaFallback = pollUntil(timeoutMs = 10_000L) {
                        RustClashVpnService.stateTracker.state == VpnLifecycleState.DISCONNECTED &&
                            !JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
                    }
                    assertTrue(
                        "Cycle 5 background stop fallback failed to disconnect cleanly " +
                            "(state=${RustClashVpnService.stateTracker.state}, status=${NativeBridge.nativeGetStatusJson()})",
                        stoppedViaFallback,
                    )
                }
            }

            // Allow async native teardown / onDestroy cleanup thread to exit cleanly.
            Thread.sleep(1_500L)

            // Hard leak assertions:
            // 1. Kernel tun0 must be gone (no leaked TUN fd).
            val postStopIfaces = uiDevice.executeShellCommand("ip addr show")
            assertFalse(
                "Zombie kernel tun0 interface remained after disconnect:\n$postStopIfaces",
                postStopIfaces.contains("tun0"),
            )

            // 2. Foreground VPN notification must be cleared (no zombie notification).
            val nm = targetContext.getSystemService(NotificationManager::class.java)
            val leftoverNotifications = nm?.activeNotifications?.filter { it.id == VPN_NOTIFICATION_ID }.orEmpty()
            assertTrue(
                "Zombie VPN foreground notification remained after disconnect: $leftoverNotifications",
                leftoverNotifications.isEmpty(),
            )

            // 3. Open FD & OS thread counts must stay tightly bounded after 5 full cycles.
            val fdsAfter = countOpenFds()
            val threadsAfter = countProcTasks()
            val fdDelta = fdsAfter - fdsBaseline
            val threadDelta = threadsAfter - threadsBaseline
            Log.i(
                TAG,
                "Post-5-cycle resource check: fds=$fdsAfter (delta=$fdDelta), threads=$threadsAfter (delta=$threadDelta)",
            )
            assertTrue(
                "Suspected FD leak across 5 VPN start/stop cycles: baseline=$fdsBaseline after=$fdsAfter delta=$fdDelta",
                fdDelta <= 16,
            )
            assertTrue(
                "Suspected thread leak across 5 VPN start/stop cycles: baseline=$threadsBaseline after=$threadsAfter delta=$threadDelta",
                threadDelta <= 8,
            )
        } finally {
            runCatching { stopVpnAndAwaitDisconnected() }
            prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, originalDemoMode).commit()
            scenario.close()
        }
    }

    @Test
    fun destructiveLiveConfigMutationsAndRedactionWhileVpnRunning() {
        assertTrue(NativeBridge.ensureLoaded())
        val stateDir = targetContext.filesDir.absolutePath
        val secretPw = "chaos-super-secret-pw-9988"

        val validYaml = """
            mixed-port: 7890
            mode: rule
            proxies:
              - name: Chaos-Live-A
                type: ss
                server: 198.51.100.41
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: $secretPw
                udp: true
              - name: Chaos-Live-B
                type: ss
                server: 198.51.100.42
                port: 8388
                cipher: chacha20-ietf-poly1305
                password: $secretPw
                udp: true
            proxy-groups:
              - name: PROXY
                type: select
                proxies:
                  - Chaos-Live-A
                  - Chaos-Live-B
                  - DIRECT
            rules:
              - DOMAIN-SUFFIX,example.com,PROXY
              - MATCH,DIRECT
        """.trimIndent() + "\n"

        val importJson = JSONObject(
            NativeBridge.nativeImportUnifiedPayload(stateDir, validYaml, true, true),
        )
        assertTrue("Failed seeding valid live YAML: $importJson", importJson.optBoolean("ok"))

        val prefs = targetContext.getSharedPreferences(
            RustClashVpnService.PREFS_VPN_SETTINGS,
            Context.MODE_PRIVATE,
        )
        val originalDemoMode = prefs.getBoolean(RustClashVpnService.KEY_DEMO_MODE, false)
        prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, false).commit()

        val scenario = ActivityScenario.launch(MainActivity::class.java)
        var createdProfileId: String? = null
        try {
            val initialProfiles = UiJsonParsers.parseProfilesSnapshot(
                NativeBridge.nativeGetProfilesSnapshotJson(stateDir),
            )
            assertNotNull("Expected valid profiles snapshot", initialProfiles)
            createdProfileId = initialProfiles!!.first

            ensureVpnConsentGranted(scenario)
            startVpnAndAwaitRunning(demoMode = false)

            val st0 = JSONObject(NativeBridge.nativeGetStatusJson())
            assertTrue("Expected running=true: $st0", st0.optBoolean("running"))
            assertFalse("Expected demoActive=false: $st0", st0.optBoolean("demoActive"))

            // 1. Save syntactically broken YAML while VPN is running -> must reject without crashing or wiping config.
            val brokenYamlRaw = NativeBridge.nativeSaveActiveYamlJson(
                stateDir,
                "proxies:\n  - name: [unclosed: {invalid\n",
            )
            val brokenYamlJson = JSONObject(brokenYamlRaw)
            assertFalse("Broken YAML must be rejected: $brokenYamlRaw", brokenYamlJson.optBoolean("ok"))
            assertTrue(
                "VPN must remain running after rejected broken YAML save",
                JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running"),
            )
            val afterBrokenSnap = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            assertTrue("Chaos-Live-A must remain intact after broken YAML", afterBrokenSnap.contains("Chaos-Live-A"))
            assertTrue("Chaos-Live-B must remain intact after broken YAML", afterBrokenSnap.contains("Chaos-Live-B"))

            // 2. Save malformed custom rules while VPN is running -> must not crash or kill VPN.
            val badRulesRaw = NativeBridge.nativeSaveCustomRulesJson(
                stateDir,
                "INVALID_RULE_KIND,example.com,PROXY\n",
            )
            val badRulesJson = JSONObject(badRulesRaw)
            Log.i(TAG, "Malformed custom rules response while live: $badRulesJson")
            assertTrue(
                "VPN must stay alive after malformed custom rules attempt",
                JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running"),
            )

            // 3. Redaction invariant across live YAML export, debug snapshot, and diagnostics.
            val exportedYamlRaw = NativeBridge.nativeGetActiveYamlJson(stateDir)
            assertTrue("nativeGetActiveYamlJson failed: $exportedYamlRaw", JSONObject(exportedYamlRaw).optBoolean("ok"))
            assertFalse(
                "Exported active YAML must NEVER leak raw proxy password",
                exportedYamlRaw.contains(secretPw),
            )

            val debugSnapRaw = NativeBridge.nativeCollectDebugSnapshotJson(
                stateDir,
                0L,
                System.currentTimeMillis(),
            )
            assertFalse(
                "Debug snapshot JSON must NEVER leak raw proxy password",
                debugSnapRaw.contains(secretPw),
            )

            val diagRaw = NativeBridge.nativeDiagnoseSiteJson(stateDir, "example.com")
            assertFalse(
                "Site diagnostics JSON must NEVER leak raw proxy password",
                diagRaw.contains(secretPw),
            )

            // 4. Delete the actively selected node while VPN is running -> hot-reload must survive cleanly.
            val delA = JSONObject(NativeBridge.nativeDeleteNodePersisted(stateDir, "Chaos-Live-A"))
            assertTrue("Live delete of Chaos-Live-A failed: $delA", delA.optBoolean("ok"))
            assertTrue(
                "VPN must stay running after deleting active node Chaos-Live-A",
                JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running"),
            )
            val snapAfterDelA = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            assertFalse("Chaos-Live-A should be deleted", snapAfterDelA.contains("Chaos-Live-A"))
            assertTrue("Chaos-Live-B should remain", snapAfterDelA.contains("Chaos-Live-B"))

            // 5. Delete the LAST remaining node while VPN is running -> must gracefully survive (DIRECT fallback).
            val delB = JSONObject(NativeBridge.nativeDeleteNodePersisted(stateDir, "Chaos-Live-B"))
            Log.i(TAG, "Live delete of final node Chaos-Live-B: $delB")
            assertTrue("Expected valid JSON response deleting final node: $delB", delB.has("ok"))
            assertTrue(
                "VPN engine must not crash/abort when final node is deleted",
                JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running"),
            )

            // 6. Delete the active profile while VPN is running (if non-starter) -> must fall back cleanly.
            val activeId = createdProfileId
            if (activeId != null && activeId != "starter-default" && activeId != "default") {
                val delProf = JSONObject(NativeBridge.nativeDeleteProfileJson(stateDir, activeId))
                Log.i(TAG, "Live delete of active profile $activeId: $delProf")
                assertTrue("Expected valid JSON response deleting active profile: $delProf", delProf.has("ok"))
                if (delProf.optBoolean("ok")) {
                    createdProfileId = null
                }
            }

            stopVpnAndAwaitDisconnected()
        } finally {
            runCatching { stopVpnAndAwaitDisconnected() }
            createdProfileId?.let { id ->
                if (id != "starter-default" && id != "default") {
                    runCatching { NativeBridge.nativeDeleteProfileJson(stateDir, id) }
                }
            }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, "Chaos-Live-A") }
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, "Chaos-Live-B") }
            prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, originalDemoMode).commit()
            scenario.close()
        }
    }

    @Test
    fun hostileSubscriptionsMalformedUrisAndClashDeepLinkSecurity() {
        assertTrue(NativeBridge.ensureLoaded())
        val stateDir = targetContext.filesDir.absolutePath
        val baselineNode = "Baseline-Intact-Node"

        // Seed a clean baseline node so we verify hostile inputs never corrupt existing config.
        val ssCreds = Base64.encodeToString(
            "chacha20-ietf-poly1305:baseline-pass-safe".toByteArray(StandardCharsets.UTF_8),
            Base64.NO_WRAP,
        )
        val seedJson = JSONObject(
            NativeBridge.nativeImportUnifiedPayload(
                stateDir,
                "ss://$ssCreds@198.51.100.55:8388#$baselineNode",
                true,
                true,
            ),
        )
        assertTrue("Failed seeding baseline node: $seedJson", seedJson.optBoolean("ok"))

        val serverRunning = AtomicBoolean(true)
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val serverThread = thread(name = "e2e-hostile-sub") {
            try {
                server.soTimeout = 10_000
                while (serverRunning.get()) {
                    val client = runCatching { server.accept() }.getOrNull() ?: continue
                    client.use { sock ->
                        sock.soTimeout = 4_000
                        val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                        val requestLine = reader.readLine().orEmpty()
                        var header = reader.readLine()
                        while (!header.isNullOrEmpty()) {
                            header = reader.readLine()
                        }
                        val path = requestLine.split(' ').getOrNull(1).orEmpty().substringBefore('?')
                        val respBytes = when (path) {
                            "/500" -> {
                                val body = "<html><body>500 Gateway Error password=html-body-secret-500</body></html>"
                                (
                                    "HTTP/1.1 500 Internal Server Error\r\n" +
                                        "Content-Type: text/html\r\n" +
                                        "Content-Length: ${body.toByteArray().size}\r\n" +
                                        "Connection: close\r\n\r\n$body"
                                    ).toByteArray(StandardCharsets.UTF_8)
                            }
                            "/empty" -> (
                                "HTTP/1.1 200 OK\r\n" +
                                    "Content-Type: text/plain\r\n" +
                                    "Content-Length: 0\r\n" +
                                    "Connection: close\r\n\r\n"
                                ).toByteArray(StandardCharsets.UTF_8)
                            "/redirect-http" -> (
                                "HTTP/1.1 302 Found\r\n" +
                                    "Location: http://evil.example.invalid/sub?token=redirect-secret-tok-302\r\n" +
                                    "Content-Length: 0\r\n" +
                                    "Connection: close\r\n\r\n"
                                ).toByteArray(StandardCharsets.UTF_8)
                            else -> {
                                val garbage = "\u0000\u0001:::not-valid-yaml[[[\n\t{{broken"
                                (
                                    "HTTP/1.1 200 OK\r\n" +
                                        "Content-Type: text/yaml\r\n" +
                                        "Content-Length: ${garbage.toByteArray().size}\r\n" +
                                        "Connection: close\r\n\r\n$garbage"
                                    ).toByteArray(StandardCharsets.UTF_8)
                            }
                        }
                        sock.getOutputStream().write(respBytes)
                        sock.getOutputStream().flush()
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }

        val hostileCases = listOf(
            "cleartext-non-loopback" to Pair(
                "http://evil.example.invalid/sub?token=cleartext-secret-tok-101",
                "cleartext-secret-tok-101",
            ),
            "http-500-html" to Pair(
                "http://127.0.0.1:$port/500?token=http500-secret-tok-102",
                "http500-secret-tok-102",
            ),
            "empty-200-body" to Pair(
                "http://127.0.0.1:$port/empty?token=empty-secret-tok-103",
                "empty-secret-tok-103",
            ),
            "garbage-yaml-body" to Pair(
                "http://127.0.0.1:$port/garbage?token=garbage-secret-tok-104",
                "garbage-secret-tok-104",
            ),
            "redirect-to-cleartext" to Pair(
                "http://127.0.0.1:$port/redirect-http?token=redir-secret-tok-105",
                "redir-secret-tok-105",
            ),
            "malformed-ss-uri" to Pair(
                "ss://!!!not-base64!!!@badhost:99999#BadSS",
                "!!!not-base64!!!",
            ),
            "malformed-vless-uri" to Pair(
                "vless://not-a-valid-uuid@:0#BadVLESS",
                "not-a-valid-uuid",
            ),
            "clash-cleartext-install" to Pair(
                "clash://install-config?url=http%3A%2F%2Fevil.example.invalid%2Fsub%3Ftoken%3Dclash-secret-tok-106",
                "clash-secret-tok-106",
            ),
            "clash-nested-bomb" to Pair(
                "clash://install-config?url=clash%3A%2F%2Finstall-config%3Furl%3Dclash%253A%252F%252Finstall-config%253Furl%253Dclash%25253A%25252F%25252Finstall-config%25253Furl%25253Dhttps%2525253A%2525252F%2525252Fevil.example%2525252Fsub%2525253Ftoken%2525253Dnested-secret-tok-107",
                "nested-secret-tok-107",
            ),
        )

        val scenario = ActivityScenario.launch(MainActivity::class.java)
        var originalLaunchIntent: Intent? = null
        try {
            for ((label, payloadAndSecret) in hostileCases) {
                val (payload, secretToken) = payloadAndSecret
                val rawResp = NativeBridge.nativeImportUnifiedPayload(stateDir, payload, true, true)
                val respJson = JSONObject(rawResp)
                Log.i(TAG, "Hostile case [$label] -> ok=${respJson.optBoolean("ok")} error=${respJson.optString("error")}")
                assertFalse("Hostile case [$label] must be rejected: $rawResp", respJson.optBoolean("ok"))

                val rawErr = respJson.optString("error")
                val uiRedactedErr = NodeImportSupport.redactSecretsForUi(rawErr)
                assertFalse(
                    "Redacted UI error for [$label] leaked secret token: $uiRedactedErr",
                    uiRedactedErr.contains(secretToken),
                )
                assertFalse(
                    "Redacted UI error for [$label] leaked redirect secret",
                    uiRedactedErr.contains("redirect-secret-tok-302"),
                )
                assertFalse(
                    "Redacted UI error for [$label] leaked HTML body password",
                    uiRedactedErr.contains("html-body-secret-500"),
                )
                assertFalse(
                    "Raw Rust JNI error for [$label] must not leak URL token '$secretToken': $rawErr",
                    rawErr.contains(secretToken) || rawErr.contains("redirect-secret-tok-302"),
                )
            }

            // Baseline node must still exist untouched after all hostile imports.
            val postHostileSnap = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            assertTrue(
                "Baseline node $baselineNode must remain intact after hostile import attempts",
                postHostileSnap.contains(baselineNode),
            )

            // UI security check: hostile clash:// deep link must require explicit confirmation,
            // NEVER display raw subscription token on screen, and Cancel must abort completely.
            dismissSystemAnrDialogs()
            composeRule.waitForIdle()

            val uiSecret = "ui-clash-secret-777"
            val hostileDeepLink =
                "clash://install-config?url=https%3A%2F%2Fevil.example.invalid%2Fsub%3Ftoken%3D$uiSecret&name=HostileSub"
            val deepLinkIntent = Intent(Intent.ACTION_VIEW, Uri.parse(hostileDeepLink)).apply {
                setPackage(targetContext.packageName)
            }
            scenario.onActivity { activity ->
                originalLaunchIntent = Intent(activity.intent)
                activity.startActivity(deepLinkIntent)
            }

            composeRule.waitUntil(timeoutMillis = 10_000L) {
                composeRule.onAllNodesWithText("确认导入外部远程订阅").fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.waitForIdle()

            assertTrue(
                "Rendered remote subscription confirmation dialog must show safe target host",
                composeRule.onAllNodes(hasText("evil.example.invalid", substring = true))
                    .fetchSemanticsNodes()
                    .isNotEmpty(),
            )
            assertTrue(
                "Rendered confirmation dialog must NEVER expose raw subscription token '$uiSecret'",
                composeRule.onAllNodes(hasText(uiSecret, substring = true)).fetchSemanticsNodes().isEmpty(),
            )

            composeRule.onNodeWithText("取消 (Cancel)").assertIsDisplayed().performClick()
            composeRule.waitUntil(timeoutMillis = 5_000L) {
                composeRule.onAllNodesWithText("确认导入外部远程订阅").fetchSemanticsNodes().isEmpty()
            }

            val profilesAfterCancel = NativeBridge.nativeGetProfilesSnapshotJson(stateDir)
            assertFalse(
                "Cancelled hostile clash:// subscription must not be imported: $profilesAfterCancel",
                profilesAfterCancel.contains("HostileSub"),
            )
        } finally {
            serverRunning.set(false)
            runCatching { server.close() }
            serverThread.join(2_000L)
            runCatching { NativeBridge.nativeDeleteNodePersisted(stateDir, baselineNode) }
            runCatching {
                scenario.onActivity { activity ->
                    originalLaunchIntent?.let { activity.setIntent(it) }
                }
            }
            scenario.close()
        }
    }

    private fun countOpenFds(): Int =
        runCatching { File("/proc/self/fd").listFiles()?.size ?: -1 }.getOrDefault(-1)

    private fun countProcTasks(): Int =
        runCatching { File("/proc/self/task").listFiles()?.size ?: -1 }.getOrDefault(-1)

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
