package io.github.rustclashlabs.rustclash

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Base64
import android.util.Log
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import io.github.rustclashlabs.rustclash.security.AndroidKeystoreVault
import io.github.rustclashlabs.rustclash.vpn.NativeBridge
import io.github.rustclashlabs.rustclash.vpn.RustClashVpnService
import io.github.rustclashlabs.rustclash.vpn.VpnLifecycleState
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * End-to-end instrumented tests executed on a real KVM-accelerated Android Emulator (x86_64).
 *
 * Covers the real Android boundaries that JVM/Robolectric unit tests cannot exercise:
 * - Real `dlopen("libproxy_ffi.so")` (16 KB ELF alignment + JNI signature binding)
 * - Real `AndroidKeyStore` AES-256-GCM master-key wrapping & encrypted vault persistence
 * - Real `VpnService` consent, `FOREGROUND_SERVICE_TYPE_SPECIAL_USE`, kernel `tun0` creation,
 *   `fd_bridge` packet ingress (`tunRxPackets`), `VpnService.protect(fd)`, live DemoCluster
 *   protocol handshakes (SS-2022, ChaCha20, AnyTLS v2, VLESS-PQ), and stop/restart cycles
 */
@RunWith(AndroidJUnit4::class)
class EmulatorVpnAndJniE2eTest {

    companion object {
        private const val TAG = "RustClashE2E"
        private const val VPN_CONSENT_REQ_CODE = 9912
    }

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
    fun nativeLibraryKeystoreAndProfileVaultRoundTrip() {
        assertTrue(
            "NativeBridge.ensureLoaded() must load libproxy_ffi.so on real Android ART",
            NativeBridge.ensureLoaded(),
        )
        assertTrue(
            "AndroidKeyStore must be available on real Android emulator",
            AndroidKeystoreVault.isKeystoreAvailable(),
        )

        // 1. Real AndroidKeyStore AES-256-GCM 32-byte master-key wrap/unwrap + tamper check.
        val rawKey = ByteArray(32) { idx -> (idx * 7 + 13).toByte() }
        val wrapped = AndroidKeystoreVault.wrapMasterKey(rawKey)
        assertNotNull("AndroidKeystoreVault.wrapMasterKey must succeed", wrapped)
        val unwrapped = AndroidKeystoreVault.unwrapMasterKey(wrapped!!)
        assertArrayEquals("Unwrapped master key must match original 32 bytes", rawKey, unwrapped)

        val tampered = wrapped.copyOf()
        tampered[tampered.lastIndex] = (tampered.last().toInt() xor 0xFF).toByte()
        assertNull(
            "Tampered AES-GCM master key blob must fail authentication",
            AndroidKeystoreVault.unwrapMasterKey(tampered),
        )

        // 2. Real SharedPreferences + Keystore encrypted string round-trip.
        val testVaultKey = "e2e_test_secret_entry"
        val secretPayload = "vless://secret-roundtrip-check"
        try {
            AndroidKeystoreVault.putEncryptedString(targetContext, testVaultKey, secretPayload)
            assertEquals(
                secretPayload,
                AndroidKeystoreVault.getDecryptedString(targetContext, testVaultKey),
            )
        } finally {
            AndroidKeystoreVault.removeEncryptedKey(targetContext, testVaultKey)
        }
        assertNull(AndroidKeystoreVault.getDecryptedString(targetContext, testVaultKey))

        // 3. Real Rust JNI encrypted ProfileManager import -> snapshot -> explain -> delete.
        val isolatedStateDir = File(
            targetContext.filesDir,
            "emulator-e2e-vault-${System.currentTimeMillis()}",
        )
        isolatedStateDir.mkdirs()
        try {
            val stateDir = isolatedStateDir.absolutePath
            val ssCreds = Base64.encodeToString(
                "chacha20-ietf-poly1305:e2e-secret-pass-9876".toByteArray(StandardCharsets.UTF_8),
                Base64.NO_WRAP,
            )
            val ssUri = "ss://$ssCreds@198.51.100.10:8388#E2E-Test-SS"

            val importJson = JSONObject(
                NativeBridge.nativeImportUnifiedPayload(stateDir, ssUri, true, true),
            )
            assertTrue("nativeImportUnifiedPayload failed: $importJson", importJson.optBoolean("ok"))
            assertTrue(
                "Expected >=1 imported node, got: $importJson",
                importJson.optInt("totalNodes") >= 1,
            )

            val snapRaw = NativeBridge.nativeGetNodeManagerSnapshot(stateDir)
            val snapJson = JSONObject(snapRaw)
            assertTrue("nativeGetNodeManagerSnapshot failed: $snapRaw", snapJson.optBoolean("ok"))
            assertTrue("Snapshot must list imported node E2E-Test-SS", snapRaw.contains("E2E-Test-SS"))
            assertFalse(
                "Redacted snapshot must NEVER leak raw proxy password",
                snapRaw.contains("e2e-secret-pass-9876"),
            )

            val profilesJson = JSONObject(NativeBridge.nativeGetProfilesSnapshotJson(stateDir))
            assertTrue(
                "nativeGetProfilesSnapshotJson failed: $profilesJson",
                profilesJson.optBoolean("ok"),
            )

            val explainJson = JSONObject(
                NativeBridge.nativeExplainRuleWithStateDirJson(stateDir, "github.com:443"),
            )
            assertTrue("nativeExplainRuleWithStateDirJson failed: $explainJson", explainJson.optBoolean("ok"))
            assertTrue(
                "Explain result must include non-empty outbound: $explainJson",
                explainJson.optString("outbound").isNotBlank(),
            )

            val deleteJson = JSONObject(
                NativeBridge.nativeDeleteNodePersisted(stateDir, "E2E-Test-SS"),
            )
            assertTrue("nativeDeleteNodePersisted failed: $deleteJson", deleteJson.optBoolean("ok"))
        } finally {
            isolatedStateDir.deleteRecursively()
        }
    }

    @Test
    fun vpnServiceDemoModeTunnelLifecycleAndLiveTraffic() {
        assertTrue(NativeBridge.ensureLoaded())

        val prefs = targetContext.getSharedPreferences(
            RustClashVpnService.PREFS_VPN_SETTINGS,
            Context.MODE_PRIVATE,
        )
        val originalDemoMode = prefs.getBoolean(RustClashVpnService.KEY_DEMO_MODE, false)
        prefs.edit().putBoolean(RustClashVpnService.KEY_DEMO_MODE, true).commit()

        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            // Ensure Android VPN consent is granted (handles both appops pre-grant and VpnConfirmDialog).
            ensureVpnConsentGranted(scenario)

            // 1. Start RustClashVpnService in self-contained Demo Mode.
            startDemoVpnAndAwaitRunning()

            val runningStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            Log.i(TAG, "Live VPN status: $runningStatus")
            assertTrue("nativeGetStatusJson must report running=true: $runningStatus", runningStatus.optBoolean("running"))
            assertTrue("nativeGetStatusJson must report demoActive=true: $runningStatus", runningStatus.optBoolean("demoActive"))
            val mixedPort = runningStatus.optInt("mixedPort")
            assertTrue("Expected live ephemeral mixedPort > 0, got $mixedPort", mixedPort > 0)
            assertTrue("Expected live rssBytes > 0: $runningStatus", runningStatus.optLong("rssBytes") > 0L)

            // 2. Verify real Android kernel tun0 interface exists with 198.18.0.1.
            val ipAddrOut = uiDevice.executeShellCommand("ip addr show")
            Log.i(TAG, "Android kernel interfaces:\n$ipAddrOut")
            assertTrue("Expected real Android kernel tun0 interface:\n$ipAddrOut", ipAddrOut.contains("tun0"))
            assertTrue(
                "Expected TUN IPv4 198.18.0.1 on tun0:\n$ipAddrOut",
                ipAddrOut.contains("198.18.0.1"),
            )

            // 3. Drive real IP packets from UID 2000 (adb shell, NOT excluded by PerAppVpnPolicy)
            //    into kernel tun0 -> fd_bridge -> smoltcp and verify tunRxPackets increments.
            uiDevice.executeShellCommand("ping -c 2 -W 1 198.19.255.254")
            val rxObserved = pollUntil(timeoutMs = 5_000L) {
                val st = JSONObject(NativeBridge.nativeGetStatusJson())
                st.optLong("tunRxPackets") > 0L
            }
            val postTunStatus = JSONObject(NativeBridge.nativeGetStatusJson())
            assertTrue(
                "Expected tunRxPackets > 0 after sending packets into tun0: $postTunStatus",
                rxObserved,
            )

            // 4. Send real HTTP request through live Mixed Port -> DemoCluster Proxy -> Local Echo Server.
            verifyHttpForwardingThroughMixedPort(mixedPort)

            // 5. Probe all DemoCluster pure-Rust protocols live in Android ART
            //    (SS-2022, SS-ChaCha20, AnyTLS v2 TLS 1.3, VLESS+PQ ML-KEM-768+X25519).
            val latencyRaw = NativeBridge.nativeTestLatencyJson(
                targetContext.filesDir.absolutePath,
                "",
                "",
                6_000L,
            )
            Log.i(TAG, "DemoCluster protocol latency probe: $latencyRaw")
            val latencyJson = JSONObject(latencyRaw)
            assertTrue("nativeTestLatencyJson failed: $latencyRaw", latencyJson.optBoolean("ok"))
            val delays = latencyJson.optJSONObject("delays")
            assertNotNull("Expected delays map in latency response: $latencyRaw", delays)
            val expectedNodes = listOf(
                "HK-SS2022-Blake3-AES256",
                "SG-SS-ChaCha20-Poly1305",
                "LAX-AnyTLS-v2-MuxPool",
                "TYO-VLESS-PQ-Native-0RTT",
            )
            for (nodeName in expectedNodes) {
                assertTrue(
                    "Expected successful live probe for demo node '$nodeName': $latencyRaw",
                    delays!!.has(nodeName) && !delays.isNull(nodeName) && delays.optLong(nodeName, -1L) >= 0L,
                )
            }

            // 6. Verify live JNI runtime transitions: network handoff, DNS flush, low-power mode, diagnostics.
            val beforeTransitions = JSONObject(NativeBridge.nativeGetStatusJson()).optLong("networkTransitions")
            assertTrue(NativeBridge.nativeNotifyNetworkChangedWithCaps(1001L, false, false))
            val afterHandoff = JSONObject(NativeBridge.nativeGetStatusJson())
            assertTrue(
                "Expected networkTransitions to increment: before=$beforeTransitions after=$afterHandoff",
                afterHandoff.optLong("networkTransitions") > beforeTransitions,
            )
            assertFalse("Expected isWifi=false after cellular handoff: $afterHandoff", afterHandoff.optBoolean("isWifi"))
            assertTrue(
                "Expected non-negative protectedSockets counter: $afterHandoff",
                afterHandoff.optLong("protectedSockets", -1L) >= 0L,
            )
            Log.i(TAG, "Post-handoff telemetry: $afterHandoff")
            assertTrue(NativeBridge.nativeFlushDns())
            assertTrue(NativeBridge.nativeSetLowPowerMode(true))
            assertTrue(NativeBridge.nativeSetLowPowerMode(false))

            val diagJson = JSONObject(NativeBridge.nativeGetDiagnosticsJson(20))
            assertTrue("nativeGetDiagnosticsJson failed: $diagJson", diagJson.optBoolean("ok"))

            // Capture a real screenshot and live memory snapshot while VPN is connected in foreground.
            Thread.sleep(600L)
            saveScreenshot("06-home-vpn-connected.png")
            val memDir = targetContext.getExternalFilesDir("e2e-screenshots")
            if (memDir != null) {
                memDir.mkdirs()
                val memFile = File(memDir, "dumpsys-meminfo-live.txt")
                memFile.writeText(uiDevice.executeShellCommand("dumpsys meminfo ${targetContext.packageName}"))
                uiDevice.executeShellCommand("mkdir -p /data/local/tmp/rustclash-e2e-screenshots")
                uiDevice.executeShellCommand(
                    "cp ${memFile.absolutePath} /data/local/tmp/rustclash-e2e-screenshots/dumpsys-meminfo-live.txt",
                )
            }

            // 7. Stop -> Restart -> Stop lifecycle cycle (catches FD leaks / stale session token bugs).
            stopVpnAndAwaitStopped()
            startDemoVpnAndAwaitRunning()
            stopVpnAndAwaitStopped()
        } finally {
            runCatching { stopVpnAndAwaitStopped() }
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
        if (okButton != null) {
            okButton.click()
        }
        val consented = pollUntil(timeoutMs = 8_000L) {
            VpnService.prepare(targetContext) == null
        }
        if (!consented) {
            saveScreenshot("error-vpn-consent-dialog.png")
        }
        assertTrue(
            "VpnService.prepare(context) must return null after granting emulator VPN consent",
            consented,
        )
    }

    private fun startDemoVpnAndAwaitRunning() {
        val startIntent = Intent(targetContext, RustClashVpnService::class.java).apply {
            action = RustClashVpnService.ACTION_START_VPN
            putExtra(RustClashVpnService.EXTRA_DEMO_MODE, true)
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
            "RustClashVpnService failed to reach RUNNING (state=${RustClashVpnService.stateTracker.state}, " +
                "lastError=${RustClashVpnService.stateTracker.lastError}, status=${NativeBridge.nativeGetStatusJson()})",
            running,
        )
    }

    private fun stopVpnAndAwaitStopped() {
        val stopIntent = Intent(targetContext, RustClashVpnService::class.java).apply {
            action = RustClashVpnService.ACTION_STOP_VPN
        }
        RustClashVpnService.safeRequestStopVpn(targetContext, stopIntent)
        val stopped = pollUntil(timeoutMs = 10_000L) {
            val state = RustClashVpnService.stateTracker.state
            state == VpnLifecycleState.DISCONNECTED &&
                !JSONObject(NativeBridge.nativeGetStatusJson()).optBoolean("running", false)
        }
        assertTrue(
            "RustClashVpnService failed to stop cleanly (state=${RustClashVpnService.stateTracker.state}, " +
                "status=${NativeBridge.nativeGetStatusJson()})",
            stopped,
        )
    }

    private fun verifyHttpForwardingThroughMixedPort(mixedPort: Int) {
        val serverRunning = AtomicBoolean(true)
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val echoPort = server.localPort
        val serverThread = thread(name = "e2e-echo-srv") {
            try {
                server.soTimeout = 5_000
                while (serverRunning.get()) {
                    val client = runCatching { server.accept() }.getOrNull() ?: break
                    client.use { sock ->
                        sock.soTimeout = 3_000
                        val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                        var line = reader.readLine()
                        while (!line.isNullOrEmpty()) {
                            line = reader.readLine()
                        }
                        val body = "emulator-e2e-ok"
                        val resp = "HTTP/1.1 200 OK\r\n" +
                            "Content-Type: text/plain\r\n" +
                            "Content-Length: ${body.length}\r\n" +
                            "Connection: close\r\n\r\n" +
                            body
                        sock.getOutputStream().write(resp.toByteArray(StandardCharsets.UTF_8))
                        sock.getOutputStream().flush()
                    }
                    break
                }
            } finally {
                runCatching { server.close() }
            }
        }

        try {
            Socket("127.0.0.1", mixedPort).use { sock ->
                sock.soTimeout = 8_000
                val req = "GET http://127.0.0.1:$echoPort/ping HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:$echoPort\r\n" +
                    "Connection: close\r\n\r\n"
                sock.getOutputStream().write(req.toByteArray(StandardCharsets.UTF_8))
                sock.getOutputStream().flush()
                val response = sock.getInputStream().bufferedReader(StandardCharsets.UTF_8).readText()
                assertTrue("Expected HTTP 200 through mixedPort, got:\n$response", response.contains("200 OK"))
                assertTrue(
                    "Expected echoed payload 'emulator-e2e-ok' through DemoCluster proxy, got:\n$response",
                    response.contains("emulator-e2e-ok"),
                )
            }
        } finally {
            serverRunning.set(false)
            runCatching { server.close() }
            serverThread.join(2_000L)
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
