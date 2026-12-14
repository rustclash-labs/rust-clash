package io.github.rustclashlabs.rustclash.vpn

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.github.rustclashlabs.rustclash.MainActivity
import io.github.rustclashlabs.rustclash.R
import io.github.rustclashlabs.rustclash.security.AndroidKeystoreVault
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.lang.ref.WeakReference
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal fun isGlobalUnicastIpv6Address(addr: InetAddress?): Boolean {
    val v6 = addr as? Inet6Address ?: return false
    if (v6.isAnyLocalAddress ||
        v6.isLoopbackAddress ||
        v6.isLinkLocalAddress ||
        v6.isMulticastAddress ||
        v6.isSiteLocalAddress
    ) {
        return false
    }
    val raw = v6.address
    return raw.size == 16 && (raw[0].toInt() and 0xE0) == 0x20
}

internal fun hasGlobalUnicastIpv6Link(linkProperties: LinkProperties?): Boolean {
    if (linkProperties == null) return false
    val hasGlobalAddr = linkProperties.linkAddresses.any { la ->
        isGlobalUnicastIpv6Address(la.address)
    }
    if (!hasGlobalAddr) return false
    val hasIpv6DefaultRoute = linkProperties.routes.any { route ->
        route.destination.address is Inet6Address && route.destination.prefixLength == 0
    }
    return hasIpv6DefaultRoute
}

/**
 * Thread-safe lifecycle coordinator for `ConnectivityManager.NetworkCallback` and its dedicated
 * background `HandlerThread` (`rc-net-cb`).
 *
 * Lock discipline: [lock] is a **strict Level 2 leaf lock** that guards only the in-memory
 * `(activeCallback, activeThread, generation, destroyed)` fields. Thread startup, OS Binder
 * registration/unregistration, and `quitSafely()` ALWAYS execute strictly outside [lock] so
 * neither `onDestroy()` (Main Thread) nor `startVpnSessionInternal`/`stopVpnSessionInternal`
 * (`Dispatchers.IO` under `sessionMutex`) can block on I/O/Binder while holding a lock or invert
 * the 3-level Service lock hierarchy.
 */
internal class NetworkCallbackLifecycle<CB : Any, T : Any> {
    private val lock = Any()
    private var activeCallback: CB? = null
    private var activeThread: T? = null
    private var generation: Long = 0L
    private var destroyed: Boolean = false

    val hasActiveRegistration: Boolean
        get() = synchronized(lock) { activeCallback != null && activeThread != null }

    val isDestroyed: Boolean
        get() = synchronized(lock) { destroyed }

    fun isGenerationActive(expectedGeneration: Long): Boolean = synchronized(lock) {
        !destroyed && expectedGeneration != 0L && generation == expectedGeneration
    }

    fun register(
        createAndStartThread: () -> T,
        buildCallback: (registrationGen: Long) -> CB,
        registerWithOs: (callback: CB, thread: T) -> Boolean,
        unregisterWithOs: (callback: CB) -> Unit,
        quitThread: (thread: T) -> Unit,
    ): Boolean {
        unregister(
            markDestroyed = false,
            unregisterWithOs = unregisterWithOs,
            quitThread = quitThread,
        )

        val myGen = synchronized(lock) {
            if (destroyed) {
                return false
            }
            ++generation
        }

        val thread = try {
            createAndStartThread()
        } catch (t: Throwable) {
            if (t is SecurityException || t is RuntimeException) {
                return false
            }
            throw t
        }

        val callback = try {
            buildCallback(myGen)
        } catch (t: Throwable) {
            runCatching { quitThread(thread) }
            if (t is SecurityException || t is RuntimeException) {
                return false
            }
            throw t
        }

        val registered = try {
            registerWithOs(callback, thread)
        } catch (t: Throwable) {
            runCatching { quitThread(thread) }
            if (t is SecurityException || t is RuntimeException) {
                return false
            }
            throw t
        }

        if (!registered) {
            runCatching { quitThread(thread) }
            return false
        }

        val superseded = synchronized(lock) {
            if (destroyed || generation != myGen) {
                true
            } else {
                activeCallback = callback
                activeThread = thread
                false
            }
        }

        if (superseded) {
            runCatching { unregisterWithOs(callback) }
            runCatching { quitThread(thread) }
            return false
        }

        return true
    }

    fun unregister(
        markDestroyed: Boolean = false,
        unregisterWithOs: (callback: CB) -> Unit,
        quitThread: (thread: T) -> Unit,
    ): Boolean {
        val (cb, thread) = synchronized(lock) {
            if (markDestroyed) {
                destroyed = true
            }
            generation++
            val oldCb = activeCallback
            val oldThread = activeThread
            activeCallback = null
            activeThread = null
            oldCb to oldThread
        }
        if (cb != null) {
            runCatching { unregisterWithOs(cb) }
        }
        if (thread != null) {
            runCatching { quitThread(thread) }
        }
        return cb != null || thread != null
    }
}

class RustClashVpnService : VpnService() {
    private val sessionMutex = Mutex()
    private val notificationLock = Any()
    private val underlyingApplyLock = Any()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var telemetryJob: Job? = null
    private var debugSliceJob: Job? = null
    private var underlyingResyncRetryJob: Job? = null
    private val networkCallbackLifecycle =
        NetworkCallbackLifecycle<ConnectivityManager.NetworkCallback, HandlerThread>()
    private var screenStateReceiver: BroadcastReceiver? = null
    private val underlyingNetworkTracker = UnderlyingNetworkTracker()
    private val livePhysicalNetworks = ConcurrentHashMap<Long, Network>()
    private val instanceSessionToken = AtomicLong(0L)
    private val sliceCapturedForToken = AtomicLong(0L)
    private val lifecycleCoordinator = VpnServiceLifecycleCoordinator()
    private val recoveryGuard = VpnRecoveryGuard()

    @Volatile
    private var isScreenInteractive: Boolean = true

    @Volatile
    private var isPowerSaveMode: Boolean = false

    @Volatile
    private var lastScreenOffElapsedMs: Long = 0L

    @Volatile
    private var activeDemoMode: Boolean = false

    @Volatile
    private var engineRunningNative: Boolean = false

    @Volatile
    private var activeSessionEpoch: Long = 0L

    private val openPendingIntent: PendingIntent by lazy {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        PendingIntent.getActivity(
            this,
            1,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private val stopPendingIntent: PendingIntent by lazy {
        val stopIntent = Intent(this, RustClashVpnService::class.java).apply {
            action = ACTION_STOP_VPN
        }
        PendingIntent.getService(
            this,
            2,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    internal data class StartRegistrationResult(
        val startEpoch: Long,
        val promoted: Boolean,
    )

    internal data class UnderlyingApplyResult(
        val succeeded: Boolean,
        val resetApplied: Boolean? = null,
        val bindApplied: Boolean? = null,
        val error: String? = null,
    )

    @RequiresApi(Build.VERSION_CODES.S)
    private object Api31FgsHelper {
        fun isForegroundServiceStartNotAllowed(t: Throwable): Boolean =
            t is ForegroundServiceStartNotAllowedException
    }

    companion object {
        const val ACTION_START_VPN = "io.github.rustclashlabs.rustclash.action.START_VPN"
        const val ACTION_STOP_VPN = "io.github.rustclashlabs.rustclash.action.STOP_VPN"
        const val EXTRA_DEMO_MODE = "extra_demo_mode"

        const val PREFS_VPN_SETTINGS = "rust_clash_vpn_settings"
        const val KEY_PER_APP_MODE = "per_app_mode"
        const val KEY_SELECTED_PACKAGES = "selected_packages"
        const val KEY_DEMO_MODE = "demo_mode"
        const val KEY_ENABLE_IPV6 = "enable_ipv6"
        const val KEY_THEME_MODE = "theme_mode"
        const val KEY_FAVORITE_NODES = "favorite_nodes"
        const val KEY_PROFILE_ALIASES = "profile_aliases_json"
        const val KEY_DEFAULT_SUB_AUTO_UPDATE_SECS = "default_sub_auto_update_secs"
        const val VAULT_KEY_ACTIVE_YAML = "active_profile_yaml"
        const val VAULT_KEY_SUBSCRIPTION_URL = "active_subscription_url"

        private const val NOTIFICATION_CHANNEL_ID = "rust_clash_vpn_channel"
        private const val NOTIFICATION_ID = 19818
        internal const val NETWORK_CALLBACK_THREAD_NAME = "rc-net-cb"
        internal const val POST_WAKE_OEM_FREEZE_GRACE_MS: Long = 90_000L
        internal val UNDERLYING_RESYNC_RETRY_DELAYS_MS: List<Long> = listOf(1_500L, 4_000L)

        /**
         * Process-wide singleton `HandlerThread` (`rc-net-cb`) backing `ConnectivityManager`
         * callbacks, matching AOSP's own `ConnectivityThread` lifecycle.
         *
         * Android's `ConnectivityService` dispatches `CallbackHandler` Binder messages
         * asynchronously even after `unregisterNetworkCallback(cb)` returns; quitting a
         * per-session or per-Service `HandlerThread` on VPN stop/`onDestroy()` triggers
         * `MessageQueue` `IllegalStateException: sending message to a Handler on a dead thread`.
         * Keeping a single process-scoped Looper alive eliminates dead-thread races and thread
         * churn while `WeakReference<RustClashVpnService>` + `NetworkCallbackLifecycle` generation
         * guards ensure destroyed Service instances remain immediately GC-eligible.
         */
        private val sharedNetworkCallbackThread: HandlerThread by lazy {
            HandlerThread(NETWORK_CALLBACK_THREAD_NAME).apply { start() }
        }

        /**
         * Process-local weak reference to the currently alive `RustClashVpnService` instance.
         *
         * Android's `system_server` (`Vpn.java`) holds an active `BIND_VPN_SERVICE` binding for as
         * long as the TUN interface (`tun0`) is established, making plain `Context.stopService()` a
         * no-op (deferring `onDestroy()` until unbind). When Android 12–15 background limits reject
         * `Context.startService(ACTION_STOP_VPN)` (e.g., from `RustClashTileService`), invoking
         * [requestStopInProcessIfAlive] tears down `tun_fd` directly so `system_server` unbinds and
         * the VPN disconnects cleanly.
         */
        private val liveServiceInstance = AtomicReference<WeakReference<RustClashVpnService>?>(null)

        internal fun requestStopInProcessIfAlive(): Boolean =
            liveServiceInstance.get()?.get()?.requestStopInProcessFallback() == true

        private val nativeLifecycleLock = Any()
        private val statusSnapshotLock = Any()
        private val nextSessionToken = AtomicLong(0L)
        internal val activeNativeSessionToken = AtomicLong(0L)

        val stateTracker = VpnStateTracker()
        val networkHealthTracker = NetworkHealthTracker()

        private val _networkHealthState = MutableStateFlow(NetworkHealthState.HEALTHY)
        val networkHealthStateFlow: StateFlow<NetworkHealthState> = _networkHealthState.asStateFlow()

        val currentNetworkHealthState: NetworkHealthState
            get() = _networkHealthState.value

        @Volatile
        var currentUnderlyingValidated: Boolean = true
            private set

        @Volatile
        var lastUnderlyingApplySucceeded: Boolean = true
            private set

        @Volatile
        var currentUnderlyingHandle: Long = 0L
            private set

        @Volatile
        var lastKnownTunAlive: Boolean = true
            private set

        @Volatile
        var isUnderlyingResyncInProgress: Boolean = false
            private set

        @Volatile
        private var lastScreenWakeElapsedMsGlobal: Long = 0L

        @Volatile
        private var lastWakeScreenOffDurationMsGlobal: Long = 0L

        @Volatile
        internal var elapsedRealtimeClock: () -> Long = {
            runCatching { SystemClock.elapsedRealtime() }.getOrDefault(0L)
        }

        @Volatile
        var lockdownWarning: String? = null
            private set

        @Volatile
        var latestStatusJson: String = "{\"running\":false}"
            private set

        @Volatile
        var latestStatusUpdatedAtMs: Long = 0L
            private set

        @Volatile
        var activeOutboundLabel: String = ""
            private set

        internal fun setUnderlyingResyncInProgress(inProgress: Boolean) {
            isUnderlyingResyncInProgress = inProgress
        }

        internal fun recordPostWakeScreenOffWindow(
            wakeElapsedMs: Long,
            screenOffDurationMs: Long,
        ) {
            lastScreenWakeElapsedMsGlobal = wakeElapsedMs
            lastWakeScreenOffDurationMsGlobal = screenOffDurationMs
        }

        internal fun clearPostWakeScreenOffWindow() {
            lastScreenWakeElapsedMsGlobal = 0L
            lastWakeScreenOffDurationMsGlobal = 0L
        }

        fun currentPostWakeScreenOffDurationMs(
            nowElapsedMs: Long = elapsedRealtimeClock(),
        ): Long {
            val wakeAt = lastScreenWakeElapsedMsGlobal
            val sleepDur = lastWakeScreenOffDurationMsGlobal
            if (wakeAt <= 0L || sleepDur <= 0L || nowElapsedMs < wakeAt) {
                return 0L
            }
            return if ((nowElapsedMs - wakeAt) <= POST_WAKE_OEM_FREEZE_GRACE_MS) sleepDur else 0L
        }

        internal fun publishUnderlyingLinkState(
            activeHandle: Long,
            isValidated: Boolean,
        ) {
            currentUnderlyingHandle = activeHandle
            currentUnderlyingValidated = activeHandle != 0L && isValidated
            stateTracker.onUnderlyingNetworkStateChanged(activeHandle, isValidated)
        }

        internal fun publishUnderlyingApplyResult(succeeded: Boolean) {
            lastUnderlyingApplySucceeded = succeeded
            stateTracker.onUnderlyingApplyResult(succeeded)
        }

        internal fun publishNetworkHealthState(health: NetworkHealthState) {
            networkHealthTracker.updateState(health)
            stateTracker.onNetworkHealthChanged(health)
            _networkHealthState.value = health
        }

        /**
         * Evaluates passive network health combining `android_status_json_core` JSON with the latest
         * Android underlying-network validation, apply, active-resync, and post-wake OEM-freeze grace
         * state, and publishes it to [networkHealthStateFlow], [currentNetworkHealthState], and [stateTracker].
         */
        fun evaluateAndPublishNetworkHealth(
            statusJson: String? = null,
            isScreenInteractive: Boolean = true,
            isDeviceIdleDoze: Boolean = false,
            screenOffDurationMs: Long = currentPostWakeScreenOffDurationMs(),
            hasOsFirewallEpermEvidence: Boolean = false,
            isResyncInProgress: Boolean = isUnderlyingResyncInProgress,
        ): NetworkHealthState {
            val effectiveHandleOverride = if (currentUnderlyingHandle != 0L || stateTracker.state == VpnLifecycleState.RECONNECTING) {
                currentUnderlyingHandle
            } else {
                null
            }
            val next = networkHealthTracker.evaluateStatusJsonAndRecord(
                rawStatusJson = statusJson,
                vpnState = stateTracker.state,
                activeHandleOverride = effectiveHandleOverride,
                isUnderlyingValidated = currentUnderlyingValidated,
                lastUnderlyingApplySucceeded = lastUnderlyingApplySucceeded,
                isScreenInteractive = isScreenInteractive,
                isDeviceIdleDoze = isDeviceIdleDoze,
                screenOffDurationMs = screenOffDurationMs,
                hasOsFirewallEpermEvidence = hasOsFirewallEpermEvidence,
                isResyncInProgress = isResyncInProgress,
            )
            lastKnownTunAlive = networkHealthTracker.lastTunAlive
            stateTracker.onNetworkHealthChanged(next)
            _networkHealthState.value = next
            return next
        }

        internal fun resetNetworkHealthStateOnIdle() {
            currentUnderlyingHandle = 0L
            currentUnderlyingValidated = true
            lastUnderlyingApplySucceeded = true
            lastKnownTunAlive = true
            isUnderlyingResyncInProgress = false
            clearPostWakeScreenOffWindow()
            networkHealthTracker.resetSession(NetworkHealthState.HEALTHY)
            stateTracker.onNetworkHealthChanged(NetworkHealthState.HEALTHY)
            _networkHealthState.value = NetworkHealthState.HEALTHY
        }

        internal fun pulseUnderlyingNetworksOnce(
            applyNull: () -> Boolean,
            applyTarget: () -> Boolean,
        ): UnderlyingApplyResult {
            val resetOk = try {
                applyNull()
            } catch (t: Throwable) {
                return UnderlyingApplyResult(
                    succeeded = false,
                    resetApplied = false,
                    bindApplied = null,
                    error = t.message ?: t.javaClass.simpleName,
                )
            }
            val bindOk = try {
                applyTarget()
            } catch (t: Throwable) {
                return UnderlyingApplyResult(
                    succeeded = false,
                    resetApplied = resetOk,
                    bindApplied = false,
                    error = t.message ?: t.javaClass.simpleName,
                )
            }
            val succeeded = resetOk && bindOk
            return UnderlyingApplyResult(
                succeeded = succeeded,
                resetApplied = resetOk,
                bindApplied = bindOk,
                error = if (!succeeded) {
                    "setUnderlyingNetworks returned false (resetOk=$resetOk, bindOk=$bindOk)"
                } else {
                    null
                },
            )
        }

        internal fun applyUnderlyingNetworksOnce(
            apply: () -> Boolean,
        ): UnderlyingApplyResult = try {
            val ok = apply()
            UnderlyingApplyResult(
                succeeded = ok,
                bindApplied = ok,
                error = if (!ok) "setUnderlyingNetworks returned false" else null,
            )
        } catch (t: Throwable) {
            UnderlyingApplyResult(
                succeeded = false,
                bindApplied = false,
                error = t.message ?: t.javaClass.simpleName,
            )
        }

        internal suspend fun executeBoundedUnderlyingApplyWithRetry(
            retryDelaysMs: List<Long> = UNDERLYING_RESYNC_RETRY_DELAYS_MS,
            sleepFn: suspend (Long) -> Unit = { ms -> delay(ms) },
            shouldContinue: () -> Boolean,
            attemptApply: () -> UnderlyingApplyResult,
            onAttemptFailed: (attempt: Int, willRetry: Boolean, result: UnderlyingApplyResult) -> Unit,
            onSucceeded: (attempt: Int, result: UnderlyingApplyResult) -> Unit,
        ): UnderlyingApplyResult {
            var attempt = 1
            var lastResult = attemptApply()
            if (lastResult.succeeded) {
                onSucceeded(attempt, lastResult)
                return lastResult
            }
            onAttemptFailed(attempt, retryDelaysMs.isNotEmpty(), lastResult)
            for ((idx, backoffMs) in retryDelaysMs.withIndex()) {
                sleepFn(backoffMs)
                if (!shouldContinue()) {
                    return lastResult
                }
                attempt++
                lastResult = attemptApply()
                if (lastResult.succeeded) {
                    onSucceeded(attempt, lastResult)
                    return lastResult
                }
                val hasMoreRetries = idx < retryDelaysMs.lastIndex
                onAttemptFailed(attempt, hasMoreRetries, lastResult)
            }
            return lastResult
        }

        /**
         * Computes whether the Rust proxy engine should operate in low-power mode (0 Hz background
         * URLTest/preconnect/auto-update & idle QUIC/HTTP2 reaping).
         * Engaged whenever the screen is non-interactive OR Android Battery Saver
         * (`PowerManager.isPowerSaveMode`) is active.
         */
        internal fun computeEffectiveLowPowerMode(
            isScreenInteractive: Boolean,
            isPowerSaveMode: Boolean,
        ): Boolean = !isScreenInteractive || isPowerSaveMode

        /**
         * Executes `ACTION_SCREEN_ON` recovery actions in deterministic order:
         * 1. Resync physical underlying network FIRST (`resyncUnderlying`) so Android's `NetworkMonitor`
         *    and `VpnService.setUnderlyingNetworks` are fresh BEFORE native probes launch.
         * 2. Recompute low-power mode AFTER resync
         *    (`setNativeLowPowerMode(computeEffectiveLowPowerMode(isScreenStillInteractive(), isPowerSaveModeActive()))`),
         *    so wake-triggered delay probes and auto-group refreshes run on the resynced link when
         *    interactive and not in Battery Saver, while staying in low-power mode if Battery Saver
         *    is active or the screen turned off again during resync.
         * 3. Capture overdue diagnostic slice if enabled.
         */
        internal suspend fun executeScreenOnWakeActions(
            shouldResyncUnderlying: Boolean,
            hasActiveSession: Boolean,
            isNativeLoaded: Boolean,
            isScreenStillInteractive: () -> Boolean,
            isPowerSaveModeActive: () -> Boolean = { false },
            resyncUnderlying: suspend () -> Unit,
            setNativeLowPowerMode: (Boolean) -> Unit,
            captureOverdueSliceIfNeeded: suspend () -> Unit = {},
        ) {
            if (shouldResyncUnderlying && hasActiveSession) {
                runCatching { resyncUnderlying() }
            }
            if (isNativeLoaded) {
                runCatching {
                    setNativeLowPowerMode(
                        computeEffectiveLowPowerMode(
                            isScreenInteractive = isScreenStillInteractive(),
                            isPowerSaveMode = isPowerSaveModeActive(),
                        ),
                    )
                }
            }
            runCatching { captureOverdueSliceIfNeeded() }
        }

        fun publishFreshStatusSnapshot(
            rawJson: String,
            expectedToken: Long,
            nowMs: Long = System.currentTimeMillis(),
        ): Boolean = synchronized(statusSnapshotLock) {
            if (expectedToken == 0L ||
                activeNativeSessionToken.get() != expectedToken ||
                stateTracker.state != VpnLifecycleState.RUNNING
            ) {
                return false
            }
            latestStatusJson = rawJson
            latestStatusUpdatedAtMs = nowMs
            true
        }

        internal fun clearFreshStatusSnapshot() {
            synchronized(statusSnapshotLock) {
                latestStatusJson = "{\"running\":false}"
                latestStatusUpdatedAtMs = 0L
            }
        }

        internal fun shouldReuseFreshStatus(
            nowMs: Long,
            lastUpdatedMs: Long,
            maxAgeMs: Long = 2_500L,
        ): Boolean = lastUpdatedMs > 0L && nowMs >= lastUpdatedMs && (nowMs - lastUpdatedMs) <= maxAgeMs

        internal fun canPostSessionNotification(
            coroutineActive: Boolean,
            serviceDestroyed: Boolean,
            instanceToken: Long,
            activeGlobalToken: Long,
            expectedToken: Long,
            lifecycleState: VpnLifecycleState,
        ): Boolean =
            coroutineActive &&
                !serviceDestroyed &&
                expectedToken != 0L &&
                instanceToken == expectedToken &&
                activeGlobalToken == expectedToken &&
                (lifecycleState == VpnLifecycleState.RUNNING || lifecycleState == VpnLifecycleState.RECONNECTING)

        /**
         * Atomically registers a new start command, transitions [stateTracker] to `STARTING`,
         * and promotes the Service to foreground under [notificationLock].
         *
         * Strict lock hierarchy: `notificationLock -> lifecycleCoordinator -> stateTracker`.
         */
        internal fun registerStartAndPromoteForeground(
            notificationLock: Any,
            coordinator: VpnServiceLifecycleCoordinator,
            stateTracker: VpnStateTracker,
            startCommandId: Int,
            promoteForeground: () -> Boolean,
            fgsRestrictedErrorMessage: String,
        ): StartRegistrationResult = synchronized(notificationLock) {
            val startEpoch = coordinator.onStartRequested(startCommandId)
            if (startEpoch == 0L) {
                return@synchronized StartRegistrationResult(startEpoch = 0L, promoted = false)
            }
            stateTracker.onStartRequested()
            val promoted = promoteForeground()
            if (!promoted) {
                coordinator.onStartAbortedBeforeLaunch(startEpoch)
                stateTracker.onError(fgsRestrictedErrorMessage)
            }
            StartRegistrationResult(startEpoch = startEpoch, promoted = promoted)
        }

        /**
         * Atomically verifies under [notificationLock] that a stop/revoke teardown has not been
         * superseded by a newer active `onStartCommand`, updates [stateTracker] + clears
         * notification, and invokes `stopSelfResult(effectiveStopStartId)` ONLY when a positive
         * delivered `startId > 0` exists.
         *
         * Never falls back to unconditional zero-arg `stopSelf()` when `stopStartId` is null or
         * `<= 0` (e.g., pure `BIND_VPN_SERVICE` binding with no `onStartCommand`): on Android,
         * `stopSelf()` on a purely bound Service is a no-op anyway, and calling it outside
         * [notificationLock] would only risk killing a newly racing `onStartCommand(startId = 1)`.
         */
        internal fun finalizeStopSession(
            notificationLock: Any,
            coordinator: VpnServiceLifecycleCoordinator,
            stateTracker: VpnStateTracker,
            expectedEpoch: Long,
            supersededAtEntry: Boolean,
            stopStartId: Int?,
            isCurrentOrIdleGlobalSession: () -> Boolean,
            onClearSessionState: () -> Unit,
            stopForegroundAndClearNotification: () -> Unit,
            requestTileSync: () -> Unit,
            stopSelfWithResult: (Int) -> Boolean,
        ): Boolean {
            var shouldRequestTileSync = false
            var finalized = false
            synchronized(notificationLock) {
                if (supersededAtEntry || coordinator.isStopSupersededByNewerStart(expectedEpoch)) {
                    return false
                }
                if (isCurrentOrIdleGlobalSession()) {
                    stateTracker.onStopped()
                    onClearSessionState()
                    shouldRequestTileSync = true
                }
                stopForegroundAndClearNotification()
                finalized = true
            }
            if (shouldRequestTileSync) {
                requestTileSync()
            }
            if (finalized) {
                val effectiveStopStartId = stopStartId?.takeIf { it > 0 }
                if (effectiveStopStartId != null) {
                    stopSelfWithResult(effectiveStopStartId)
                }
            }
            return finalized
        }

        /**
         * Atomically verifies under [notificationLock] that an aborted start has not been
         * superseded by a newer start before clearing foreground state and calling
         * `stopSelfResult(startCommandId)` (only when `startCommandId > 0`).
         */
        internal fun finalizeAbortedStartInternal(
            notificationLock: Any,
            coordinator: VpnServiceLifecycleCoordinator,
            stateTracker: VpnStateTracker,
            startEpoch: Long,
            startCommandId: Int,
            isCurrentOrIdleGlobalSession: () -> Boolean,
            onClearSessionState: () -> Unit,
            stopForegroundAndClearNotification: () -> Unit,
            requestTileSync: () -> Unit,
            stopSelfWithResult: (Int) -> Boolean,
        ): Boolean {
            var shouldRequestTileSync = false
            var shouldStopService = false
            synchronized(notificationLock) {
                if (!coordinator.shouldFinalizeFailedOrAbortedStart(startEpoch, startCommandId)) {
                    return false
                }
                if (isCurrentOrIdleGlobalSession()) {
                    stateTracker.onStopped()
                    onClearSessionState()
                    shouldRequestTileSync = true
                }
                stopForegroundAndClearNotification()
                shouldStopService = true
            }
            if (shouldRequestTileSync) {
                requestTileSync()
            }
            if (shouldStopService && startCommandId > 0) {
                stopSelfWithResult(startCommandId)
            }
            return shouldStopService
        }

        internal fun isServiceStartRestrictionException(t: Throwable): Boolean {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                Api31FgsHelper.isForegroundServiceStartNotAllowed(t)
            ) {
                return true
            }
            return t is IllegalStateException || t is SecurityException
        }

        internal fun runSafeServiceCall(block: () -> Unit): Boolean =
            try {
                block()
                true
            } catch (t: Throwable) {
                if (isServiceStartRestrictionException(t)) {
                    false
                } else {
                    throw t
                }
            }

        fun safeStartVpnForegroundService(context: Context, intent: Intent): Boolean =
            runSafeServiceCall {
                ContextCompat.startForegroundService(context, intent)
            }

        internal fun safeRequestStopVpnInternal(
            startStopIntent: () -> Unit,
            stopServiceFallback: () -> Boolean,
            inProcessStopFallback: () -> Boolean = { false },
        ): Boolean {
            val delivered = runSafeServiceCall(startStopIntent)
            if (delivered) {
                return true
            }
            // Android 12–15 background startService fallback:
            // 1. Prefer direct in-process Service teardown because `system_server` holds an active
            //    `BIND_VPN_SERVICE` binding while `tun0` is established, causing plain
            //    `Context.stopService()` to defer `onDestroy()` indefinitely.
            val stoppedInProcess = runCatching { inProcessStopFallback() }.getOrDefault(false)
            if (stoppedInProcess) {
                return true
            }
            // 2. Fallback to `Context.stopService()` if no live in-process Service instance exists.
            val stoppedRunningService = runCatching { stopServiceFallback() }.getOrDefault(false)
            if (!stoppedRunningService && activeNativeSessionToken.get() == 0L) {
                stateTracker.onStopped()
            }
            return stoppedRunningService
        }

        fun safeRequestStopVpn(context: Context, intent: Intent): Boolean =
            safeRequestStopVpnInternal(
                startStopIntent = { context.startService(intent) },
                stopServiceFallback = { context.stopService(intent) },
                inProcessStopFallback = { requestStopInProcessIfAlive() },
            )

        fun formatBytesPerSec(bytes: Long): String =
            when {
                bytes >= 1_048_576L -> String.format("%.1f MB/s", bytes / 1_048_576.0)
                bytes >= 1_024L -> String.format("%.1f KB/s", bytes / 1_024.0)
                else -> "$bytes B/s"
            }

        fun updateLockdownWarning(warning: String?) {
            lockdownWarning = warning
        }
    }

    /**
     * Invoked directly from Rust (`CallbackSocketProtector` in `crates/proxy-ffi/src/android_jni.rs`)
     * on **every** outbound TCP, UDP, and bootstrap DNS socket BEFORE `connect()`.
     */
    @Suppress("unused")
    fun protectSocket(fd: Int): Boolean = runCatching { protect(fd) }.getOrDefault(false)

    private fun isStartSupersededOrCancelled(startEpoch: Long, startCommandId: Int): Boolean =
        lifecycleCoordinator.isStartSupersededOrCancelled(
            startEpoch = startEpoch,
            startCommandId = startCommandId,
            scopeActive = serviceScope.isActive,
        )

    private fun isCurrentOrIdleGlobalSession(token: Long): Boolean {
        val active = activeNativeSessionToken.get()
        return active == 0L || (token != 0L && active == token)
    }

    private suspend fun cancelAndJoinTelemetryJob() {
        val job = telemetryJob
        telemetryJob = null
        if (job != null) {
            withTimeoutOrNull(500L) {
                job.cancelAndJoin()
            } ?: job.cancel()
        }
    }

    private fun stopForegroundAndClearNotification() {
        synchronized(notificationLock) {
            runCatching { stopForegroundCompat() }
            runCatching {
                getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
            }
        }
    }

    private fun finalizeAbortedStart(
        startEpoch: Long,
        startCommandId: Int,
        stoppedToken: Long = 0L,
    ) {
        finalizeAbortedStartInternal(
            notificationLock = notificationLock,
            coordinator = lifecycleCoordinator,
            stateTracker = stateTracker,
            startEpoch = startEpoch,
            startCommandId = startCommandId,
            isCurrentOrIdleGlobalSession = { isCurrentOrIdleGlobalSession(stoppedToken) },
            onClearSessionState = {
                activeOutboundLabel = ""
                clearFreshStatusSnapshot()
                resetNetworkHealthStateOnIdle()
            },
            stopForegroundAndClearNotification = { stopForegroundAndClearNotification() },
            requestTileSync = { RustClashTileService.requestTileSync(this) },
            stopSelfWithResult = { cmdId -> stopSelfResult(cmdId) },
        )
    }

    private fun captureStoppingSliceOnce(
        context: Context,
        stateDir: String,
        token: Long,
        revokedBySystem: Boolean,
        trigger: String,
    ) {
        if (token == 0L) return
        if (activeNativeSessionToken.get() != token) return
        if (!sliceCapturedForToken.compareAndSet(0L, token)) return
        if (DebugLogManager.isEnabled(context)) {
            DebugLogManager.onVpnSessionStopping(revokedBySystem)
            runCatching {
                DebugLogManager.captureSlice(
                    context = context,
                    stateDir = stateDir,
                    trigger = trigger,
                )
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        liveServiceInstance.set(WeakReference(this))
        DebugLogManager.installDebugStrictModeOnce()
        DebugLogManager.installCrashBreadcrumbHook(applicationContext)
        ensureNotificationChannel()
        val pm = getSystemService(PowerManager::class.java)
        isScreenInteractive = pm?.isInteractive ?: true
        isPowerSaveMode = queryPowerSaveMode(pm)
    }

    internal fun requestStopInProcessFallback(): Boolean {
        val stopEpoch: Long
        val capturedCmdId: Int?
        synchronized(notificationLock) {
            if (lifecycleCoordinator.isDestroyed) {
                return false
            }
            stopEpoch = lifecycleCoordinator.onStopRequested(0)
            capturedCmdId = lifecycleCoordinator.lastDeliveredCommandId.takeIf { it > 0 }
            stateTracker.onStopRequested()
        }
        RustClashTileService.requestTileSync(this)
        serviceScope.launch {
            sessionMutex.withLock {
                stopVpnSessionInternal(
                    revokedBySystem = false,
                    expectedEpoch = stopEpoch,
                    stopStartId = capturedCmdId,
                )
            }
        }
        return true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_VPN -> {
                val stopEpoch = synchronized(notificationLock) {
                    val epoch = lifecycleCoordinator.onStopRequested(startId)
                    stateTracker.onStopRequested()
                    epoch
                }
                RustClashTileService.requestTileSync(this)
                val stopCmdId = startId
                serviceScope.launch {
                    sessionMutex.withLock {
                        stopVpnSessionInternal(
                            revokedBySystem = false,
                            expectedEpoch = stopEpoch,
                            stopStartId = stopCmdId,
                        )
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_START_VPN, SERVICE_INTERFACE -> {
                val prefs = getSharedPreferences(PREFS_VPN_SETTINGS, Context.MODE_PRIVATE)
                val demoMode = intent.getBooleanExtra(
                    EXTRA_DEMO_MODE,
                    prefs.getBoolean(KEY_DEMO_MODE, false),
                )

                // Atomically register start epoch, transition state to STARTING, and promote
                // foreground on the main thread under `notificationLock` within Android's 5s FGS
                // budget so concurrent IO stop/revoke/abort finalizers cannot clobber STARTING or
                // strip this session's foreground notification.
                val startReg = registerStartAndPromoteForeground(
                    notificationLock = notificationLock,
                    coordinator = lifecycleCoordinator,
                    stateTracker = stateTracker,
                    startCommandId = startId,
                    promoteForeground = {
                        promoteForeground("RustClash 正在连接…", "正在初始化 TUN 隧道与出站套接字保护")
                    },
                    fgsRestrictedErrorMessage = "系统限制了后台启动 VPN 前台服务，请返回应用前台后重试连接",
                )
                if (startReg.startEpoch == 0L) {
                    if (startId > 0) {
                        stopSelfResult(startId)
                    }
                    return START_NOT_STICKY
                }
                if (!startReg.promoted) {
                    RustClashTileService.requestTileSync(this)
                    if (startId > 0) {
                        stopSelfResult(startId)
                    }
                    return START_NOT_STICKY
                }
                RustClashTileService.requestTileSync(this)

                val startEpoch = startReg.startEpoch
                val startCmdId = startId
                serviceScope.launch {
                    sessionMutex.withLock {
                        startVpnSessionInternal(
                            demoMode = demoMode,
                            startCommandId = startCmdId,
                            startEpoch = startEpoch,
                        )
                    }
                }
                return START_NOT_STICKY
            }
            null -> {
                lifecycleCoordinator.recordDeliveredCommandId(startId)
                if (instanceSessionToken.get() == 0L && !isSessionRunningOrReconnecting()) {
                    if (startId > 0) {
                        stopSelfResult(startId)
                    }
                }
                return START_NOT_STICKY
            }
            else -> {
                lifecycleCoordinator.recordDeliveredCommandId(startId)
                return START_NOT_STICKY
            }
        }
    }

    private data class InitialPhysicalNetworkSnapshot(
        val network: Network,
        val caps: NetworkCapabilities,
        val linkProperties: LinkProperties?,
    )

    private fun captureInitialPhysicalNetworkSnapshot(
        cm: ConnectivityManager?,
    ): InitialPhysicalNetworkSnapshot? {
        if (cm == null) return null
        val active = runCatching { cm.activeNetwork }.getOrNull() ?: return null
        val caps = runCatching { cm.getNetworkCapabilities(active) }.getOrNull() ?: return null
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return null
        }
        val lp = runCatching { cm.getLinkProperties(active) }.getOrNull()
        return InitialPhysicalNetworkSnapshot(
            network = active,
            caps = caps,
            linkProperties = lp,
        )
    }

    private suspend fun startVpnSessionInternal(
        demoMode: Boolean,
        startCommandId: Int,
        startEpoch: Long,
    ) {
        // Ensure any previous session owned by this Service instance is cleanly stopped before re-starting.
        val priorToken = instanceSessionToken.getAndSet(0L)
        activeSessionEpoch = 0L
        engineRunningNative = false
        activeDemoMode = demoMode
        lastScreenOffElapsedMs = 0L
        clearPostWakeScreenOffWindow()
        setUnderlyingResyncInProgress(false)
        cancelAndJoinTelemetryJob()
        debugSliceJob?.cancel()
        debugSliceJob = null
        underlyingResyncRetryJob?.cancel()
        underlyingResyncRetryJob = null
        unregisterNetworkHandoffObserver()
        unregisterScreenStateObserver()
        underlyingNetworkTracker.reset()
        underlyingNetworkTracker.setSingleBestMatchingMode(Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        livePhysicalNetworks.clear()
        networkHealthTracker.resetSession(NetworkHealthState.CHECKING)
        publishUnderlyingLinkState(activeHandle = 0L, isValidated = true)
        publishUnderlyingApplyResult(true)
        publishNetworkHealthState(NetworkHealthState.CHECKING)
        lastKnownTunAlive = true

        if (priorToken != 0L) {
            synchronized(nativeLifecycleLock) {
                if (activeNativeSessionToken.compareAndSet(priorToken, 0L) && NativeBridge.isLoadedFast) {
                    runCatching { NativeBridge.nativeStopVpn() }
                }
            }
            clearFreshStatusSnapshot()
        }
        sliceCapturedForToken.set(0L)

        if (isStartSupersededOrCancelled(startEpoch, startCommandId)) {
            finalizeAbortedStart(startEpoch, startCommandId, stoppedToken = priorToken)
            return
        }

        if (!NativeBridge.ensureLoaded()) {
            var shouldFinalize = false
            synchronized(notificationLock) {
                if (lifecycleCoordinator.shouldFinalizeFailedOrAbortedStart(startEpoch, startCommandId)) {
                    stateTracker.onError("当前设备架构未能加载 Rust 核心库 (libproxy_ffi.so)")
                    stopForegroundAndClearNotification()
                    shouldFinalize = true
                }
            }
            if (shouldFinalize) {
                RustClashTileService.requestTileSync(this)
                if (startCommandId > 0) {
                    stopSelfResult(startCommandId)
                }
            }
            return
        }

        DebugLogManager.syncNativeDebugFlag(this)

        val prefs = getSharedPreferences(PREFS_VPN_SETTINGS, Context.MODE_PRIVATE)
        val perAppMode = PerAppMode.fromWire(prefs.getString(KEY_PER_APP_MODE, null))
        val selectedPkgs = prefs.getStringSet(KEY_SELECTED_PACKAGES, emptySet())?.toSet() ?: emptySet()
        val enableIpv6 = prefs.getBoolean(KEY_ENABLE_IPV6, true)
        val storedYaml = AndroidKeystoreVault.getDecryptedString(this, VAULT_KEY_ACTIVE_YAML) ?: ""

        val sessionCfg = VpnSessionConfig(
            enableIpv6 = enableIpv6,
            perAppMode = perAppMode,
            selectedPackages = selectedPkgs,
            demoMode = demoMode,
        ).validated()

        val lockdownActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            isLockdownEnabled
        } else {
            false
        }

        val perAppPlan = PerAppVpnPolicy.buildPlan(
            mode = sessionCfg.perAppMode,
            selectedPackages = sessionCfg.selectedPackages,
            selfPackageName = packageName,
            isLockdownEnabled = lockdownActive,
        )
        lockdownWarning = perAppPlan.lockdownConflictWarning

        // RAII guard on the Java side up to the exact point `detachFd()` transfers ownership into
        // `NativeBridge.nativeStartVpnWithStateDir` (which wraps `tun_fd` in Rust `OwnedFd` on line 1).
        var pendingPfd: ParcelFileDescriptor? = null
        val myToken = nextSessionToken.incrementAndGet()
        try {
            if (isStartSupersededOrCancelled(startEpoch, startCommandId)) {
                finalizeAbortedStart(startEpoch, startCommandId)
                return
            }

            if (perAppPlan.blockingError != null) {
                throw IllegalStateException(perAppPlan.blockingError)
            }

            // Capture physical NOT_VPN network BEFORE `builder.establish()` switches `cm.activeNetwork` to `tun0`.
            val cm = getSystemService(ConnectivityManager::class.java)
            val initialPhysicalSnapshot = captureInitialPhysicalNetworkSnapshot(cm)

            val underlyingNetwork = initialPhysicalSnapshot?.network
            val established = try {
                createConfiguredVpnBuilder(
                    sessionCfg = sessionCfg,
                    underlyingNetwork = underlyingNetwork,
                    perAppPlan = perAppPlan,
                    useSplitRoutes = true,
                ).establish()
            } catch (_: IllegalArgumentException) {
                createConfiguredVpnBuilder(
                    sessionCfg = sessionCfg,
                    underlyingNetwork = underlyingNetwork,
                    perAppPlan = perAppPlan,
                    useSplitRoutes = false,
                ).establish()
            } ?: throw IllegalStateException("无法建立系统 VPN 隧道：连接授权缺失或被其他 VPN 应用抢占")
            pendingPfd = established

            // Atomically transfer exclusive FD ownership to Rust (`OwnedFd::from_raw_fd(tun_fd)`).
            val detachedFd = established.detachFd()
            pendingPfd = null

            var abortedBeforeNativeStart = false
            val startJsonStr = synchronized(nativeLifecycleLock) {
                if (isStartSupersededOrCancelled(startEpoch, startCommandId)) {
                    runCatching { ParcelFileDescriptor.adoptFd(detachedFd).close() }
                    abortedBeforeNativeStart = true
                    ""
                } else {
                    val rawJson = try {
                        NativeBridge.nativeStartVpnWithStateDir(
                            vpnService = this,
                            tunFd = detachedFd,
                            stateDir = filesDir.absolutePath,
                            yamlConfig = storedYaml,
                            demoMode = sessionCfg.demoMode,
                            enableIpv6 = sessionCfg.enableIpv6,
                        )
                    } catch (jniErr: Throwable) {
                        activeNativeSessionToken.set(0L)
                        if (NativeBridge.isLoadedFast) {
                            runCatching { NativeBridge.nativeStopVpn() }
                        }
                        throw jniErr
                    }
                    val startedOk = runCatching {
                        JSONObject(rawJson).optBoolean("ok", false)
                    }.getOrDefault(false)
                    if (startedOk) {
                        activeNativeSessionToken.set(myToken)
                        instanceSessionToken.set(myToken)
                        activeSessionEpoch = startEpoch
                        engineRunningNative = true
                    }
                    rawJson
                }
            }

            if (abortedBeforeNativeStart) {
                finalizeAbortedStart(startEpoch, startCommandId)
                return
            }

            val resp = JSONObject(startJsonStr)
            if (!resp.optBoolean("ok", false)) {
                val err = NodeImportSupport.redactSecretsForUi(
                    resp.optString("error", "Unknown Rust JNI start failure"),
                )
                throw IllegalStateException(err)
            }

            // Guard against `onRevoke()` / `onDestroy()` / newer `ACTION_STOP_VPN` arriving while
            // `nativeStartVpnWithStateDir` was executing: atomically check lifecycle under
            // `notificationLock` before transitioning to RUNNING, or tear down `myToken` cleanly.
            val becameRunning = synchronized(notificationLock) {
                if (isStartSupersededOrCancelled(startEpoch, startCommandId)) {
                    false
                } else {
                    stateTracker.onRunning()
                    true
                }
            }
            if (!becameRunning) {
                val tok = instanceSessionToken.getAndSet(0L)
                activeSessionEpoch = 0L
                engineRunningNative = false
                synchronized(nativeLifecycleLock) {
                    if (tok != 0L && activeNativeSessionToken.compareAndSet(tok, 0L) && NativeBridge.isLoadedFast) {
                        runCatching { NativeBridge.nativeStopVpn() }
                    }
                }
                finalizeAbortedStart(startEpoch, startCommandId, stoppedToken = tok)
                return
            }

            if (storedYaml.isNotEmpty()) {
                // Remove legacy Keystore blob once migrated into persistent ProfileManager without invoking Keystore encrypt
                runCatching { AndroidKeystoreVault.removeEncryptedKey(this, VAULT_KEY_ACTIVE_YAML) }
            }

            val pm = getSystemService(PowerManager::class.java)
            isScreenInteractive = pm?.isInteractive ?: true
            isPowerSaveMode = queryPowerSaveMode(pm)
            lastScreenOffElapsedMs = if (isScreenInteractive) 0L else SystemClock.elapsedRealtime()
            runCatching {
                NativeBridge.nativeSetLowPowerMode(
                    computeEffectiveLowPowerMode(
                        isScreenInteractive = isScreenInteractive,
                        isPowerSaveMode = isPowerSaveMode,
                    ),
                )
            }
            DebugLogManager.onVpnSessionStarted(
                context = this,
                isInteractive = isScreenInteractive,
                demoMode = sessionCfg.demoMode,
                enableIpv6 = sessionCfg.enableIpv6,
            )

            if (initialPhysicalSnapshot != null) {
                applyCapabilitiesTransition(
                    network = initialPhysicalSnapshot.network,
                    caps = initialPhysicalSnapshot.caps,
                    lp = initialPhysicalSnapshot.linkProperties,
                    eventType = "NET_AVAILABLE",
                )
            } else {
                publishNetworkHealthState(stateTracker.networkHealthState)
            }

            registerScreenStateObserver()
            registerNetworkHandoffObserver()
            if (isScreenInteractive) {
                startNotificationTicker()
                startDebugSliceTicker()
            }
            RustClashTileService.requestTileSync(this)
        } catch (t: Throwable) {
            telemetryJob?.cancel()
            telemetryJob = null
            debugSliceJob?.cancel()
            debugSliceJob = null
            underlyingResyncRetryJob?.cancel()
            underlyingResyncRetryJob = null
            unregisterNetworkHandoffObserver()
            unregisterScreenStateObserver()
            livePhysicalNetworks.clear()
            lastScreenOffElapsedMs = 0L
            val tok = instanceSessionToken.getAndSet(0L)
            activeSessionEpoch = 0L
            engineRunningNative = false
            val errMsg = NodeImportSupport.redactSecretsForUi(t.message ?: t.javaClass.simpleName)
            DebugLogManager.onVpnSessionError(errMsg)
            synchronized(nativeLifecycleLock) {
                if (tok != 0L && activeNativeSessionToken.compareAndSet(tok, 0L) && NativeBridge.isLoadedFast) {
                    runCatching { NativeBridge.nativeStopVpn() }
                }
            }
            var shouldFinalize = false
            synchronized(notificationLock) {
                if (lifecycleCoordinator.shouldFinalizeFailedOrAbortedStart(startEpoch, startCommandId) &&
                    isCurrentOrIdleGlobalSession(tok)
                ) {
                    activeOutboundLabel = ""
                    if (!lifecycleCoordinator.isRevokedForCurrentSession &&
                        stateTracker.state != VpnLifecycleState.REVOKED
                    ) {
                        stateTracker.onError(errMsg)
                    }
                    clearFreshStatusSnapshot()
                    resetNetworkHealthStateOnIdle()
                    stopForegroundAndClearNotification()
                    shouldFinalize = true
                }
            }
            if (shouldFinalize) {
                RustClashTileService.requestTileSync(this)
                if (startCommandId > 0) {
                    stopSelfResult(startCommandId)
                }
            }
        } finally {
            runCatching { pendingPfd?.close() }
        }
    }

    private fun isDeviceIdleDoze(): Boolean = runCatching {
        getSystemService(PowerManager::class.java)?.isDeviceIdleMode ?: false
    }.getOrDefault(false)

    private fun queryPowerSaveMode(
        pm: PowerManager? = getSystemService(PowerManager::class.java),
    ): Boolean = runCatching {
        pm?.isPowerSaveMode ?: false
    }.getOrDefault(false)

    private fun dispatchNativeLowPowerModeUpdate() {
        if (!NativeBridge.isLoadedFast) return
        serviceScope.launch {
            val lowPower = computeEffectiveLowPowerMode(
                isScreenInteractive = isScreenInteractive,
                isPowerSaveMode = isPowerSaveMode,
            )
            // Preserve the ACTION_SCREEN_ON invariant: while an underlying-network wake resync
            // is in progress, never exit low-power mode prematurely (`executeScreenOnWakeActions`
            // will apply the latest effective low-power state immediately after resync finishes).
            if (lowPower || !isUnderlyingResyncInProgress) {
                runCatching { NativeBridge.nativeSetLowPowerMode(lowPower) }
            }
        }
    }

    private fun registerScreenStateObserver() {
        unregisterScreenStateObserver()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        isScreenInteractive = false
                        isPowerSaveMode = queryPowerSaveMode()
                        lastScreenOffElapsedMs = SystemClock.elapsedRealtime()
                        DebugLogManager.onScreenInteractiveChanged(false)
                        dispatchNativeLowPowerModeUpdate()
                        telemetryJob?.cancel()
                        telemetryJob = null
                        debugSliceJob?.cancel()
                        debugSliceJob = null
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        val wakeElapsedMs = SystemClock.elapsedRealtime()
                        val priorOffElapsedMs = lastScreenOffElapsedMs
                        lastScreenOffElapsedMs = 0L
                        isScreenInteractive = true
                        isPowerSaveMode = queryPowerSaveMode()
                        DebugLogManager.onScreenInteractiveChanged(true)
                        val expectedToken = instanceSessionToken.get()
                        val activeHandleAtWake = underlyingNetworkTracker.currentActiveHandle()
                        val shouldResyncUnderlying = shouldResyncUnderlyingOnScreenWake(
                            lastScreenOffElapsedMs = priorOffElapsedMs,
                            nowElapsedMs = wakeElapsedMs,
                            currentEffectiveHandle = activeHandleAtWake,
                        )
                        val screenOffDurationMs = if (priorOffElapsedMs > 0L && wakeElapsedMs >= priorOffElapsedMs) {
                            wakeElapsedMs - priorOffElapsedMs
                        } else {
                            0L
                        }
                        recordPostWakeScreenOffWindow(
                            wakeElapsedMs = wakeElapsedMs,
                            screenOffDurationMs = screenOffDurationMs,
                        )
                        if (!lifecycleCoordinator.isDestroyed &&
                            !lifecycleCoordinator.isRevokedForCurrentSession &&
                            isSessionRunningOrReconnecting()
                        ) {
                            startNotificationTicker()
                            startDebugSliceTicker()
                        }
                        val shouldCaptureOverdueSlice =
                            stateTracker.state != VpnLifecycleState.RECONNECTING &&
                                DebugLogManager.isEnabled(this@RustClashVpnService) &&
                                DebugLogManager.currentWindowAgeMs() >=
                                DebugLogManager.getSliceIntervalSecs(this@RustClashVpnService) * 1000L
                        if (NativeBridge.isLoadedFast || shouldResyncUnderlying || shouldCaptureOverdueSlice) {
                            serviceScope.launch {
                                executeScreenOnWakeActions(
                                    shouldResyncUnderlying = shouldResyncUnderlying,
                                    hasActiveSession = expectedToken != 0L,
                                    isNativeLoaded = NativeBridge.isLoadedFast,
                                    isScreenStillInteractive = { isScreenInteractive },
                                    isPowerSaveModeActive = { isPowerSaveMode },
                                    resyncUnderlying = {
                                        resyncUnderlyingNetworkAfterScreenWake(
                                            expectedToken = expectedToken,
                                            screenOffDurationMs = screenOffDurationMs,
                                        )
                                    },
                                    setNativeLowPowerMode = { lowPower ->
                                        NativeBridge.nativeSetLowPowerMode(lowPower)
                                    },
                                    captureOverdueSliceIfNeeded = {
                                        if (shouldCaptureOverdueSlice &&
                                            stateTracker.state != VpnLifecycleState.RECONNECTING &&
                                            DebugLogManager.isEnabled(this@RustClashVpnService)
                                        ) {
                                            val intervalMs =
                                                DebugLogManager.getSliceIntervalSecs(this@RustClashVpnService) * 1000L
                                            if (DebugLogManager.currentWindowAgeMs() >= intervalMs) {
                                                DebugLogManager.captureSlice(
                                                    context = this@RustClashVpnService,
                                                    stateDir = filesDir.absolutePath,
                                                    trigger = "screen-on",
                                                )
                                            }
                                        }
                                    },
                                )
                            }
                        }
                    }
                    PowerManager.ACTION_POWER_SAVE_MODE_CHANGED -> {
                        val pm = getSystemService(PowerManager::class.java)
                        val powerSave = queryPowerSaveMode(pm)
                        isPowerSaveMode = powerSave
                        val interactive = isScreenInteractive
                        val effectiveLowPower = computeEffectiveLowPowerMode(
                            isScreenInteractive = interactive,
                            isPowerSaveMode = powerSave,
                        )
                        DebugLogManager.recordEvent(
                            "POWER_SAVE_MODE",
                            "powerSave=$powerSave interactive=$interactive lowPower=$effectiveLowPower",
                        )
                        dispatchNativeLowPowerModeUpdate()
                    }
                    PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                        val pm = getSystemService(PowerManager::class.java)
                        val isDoze = pm?.isDeviceIdleMode ?: false
                        val interactive = pm?.isInteractive ?: isScreenInteractive
                        DebugLogManager.onDeviceIdleModeChanged(isDoze = isDoze, interactive = interactive)
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        runCatching {
            ContextCompat.registerReceiver(
                this,
                receiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            screenStateReceiver = receiver
        }
    }

    /**
     * Re-evaluates live physical `NOT_VPN` networks on `ACTION_SCREEN_ON` after prolonged sleep
     * (`>= 3 min`, e.g. Doze or Honor MagicOS 30m background UID network cut) or when no active
     * underlying handle is bound:
     * 1. Prunes stale `livePhysicalNetworks` entries whose OS link vanished while frozen.
     * 2. Ranks all live physical `NOT_VPN` links and reconciles `UnderlyingNetworkTracker` + Rust.
     * 3. Calls `ConnectivityManager.reportNetworkConnectivity(..., true)` to break Android
     *    `NetworkMonitor` out of multi-minute validation backoff if screen-off probes failed.
     * 4. Pulses `setUnderlyingNetworks(null)` -> `setUnderlyingNetworks([targetNet])` atomically
     *    under [underlyingApplyLock] and inspects the actual Boolean results (scheduling bounded
     *    1.5s / 4s backoff retries on failure instead of falsely logging success).
     */
    private fun resyncUnderlyingNetworkAfterScreenWake(
        expectedToken: Long,
        screenOffDurationMs: Long,
    ) {
        if (expectedToken == 0L ||
            instanceSessionToken.get() != expectedToken ||
            activeNativeSessionToken.get() != expectedToken ||
            lifecycleCoordinator.isDestroyed ||
            lifecycleCoordinator.isRevokedForCurrentSession ||
            !isSessionRunningOrReconnecting()
        ) {
            return
        }
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        setUnderlyingResyncInProgress(true)
        refreshPassiveNetworkHealthQuick()
        try {
            // 1. Prune any cached physical handles that vanished silently while callbacks were frozen.
            for ((handle, net) in livePhysicalNetworks.entries.toList()) {
                val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull()
                if (caps == null) {
                    livePhysicalNetworks.remove(handle, net)
                    val lostDecision = underlyingNetworkTracker.onUnderlyingLost(handle)
                    if (lostDecision.updateUnderlyingNetworks ||
                        lostDecision.notifyNative ||
                        lostDecision.triggerSessionRecovery
                    ) {
                        DebugLogManager.onNetworkLostObserved(
                            networkHandle = handle,
                            lostActiveUnderlying = lostDecision.triggerSessionRecovery,
                            fallbackHandle = lostDecision.effectiveHandle,
                        )
                        applyNetworkDecision(networkForHandle = null, decision = lostDecision)
                    }
                }
            }

            // 2. Discover all currently live networks (including active VPN handle for NetworkMonitor wakeup).
            val poolByHandle = LinkedHashMap<Long, Network>()
            for ((h, n) in livePhysicalNetworks) {
                if (h != 0L) {
                    poolByHandle[h] = n
                }
            }
            @Suppress("DEPRECATION")
            val osAllNetworks = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
            for (n in osAllNetworks) {
                val h = n.networkHandle
                if (h != 0L) {
                    poolByHandle.putIfAbsent(h, n)
                }
            }
            val activeDefault = runCatching { cm.activeNetwork }.getOrNull()
            if (activeDefault != null && activeDefault.networkHandle != 0L) {
                poolByHandle.putIfAbsent(activeDefault.networkHandle, activeDefault)
            }

            var vpnNetwork: Network? = null
            val capsByHandle = HashMap<Long, NetworkCapabilities>(poolByHandle.size)
            val lpByHandle = HashMap<Long, LinkProperties?>(poolByHandle.size)
            val candidates = ArrayList<WakeupPhysicalNetworkCandidate>(poolByHandle.size)

            for ((handle, net) in poolByHandle) {
                val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
                val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                if (isVpn) {
                    vpnNetwork = net
                    continue
                }
                val hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                if (hasInternet) {
                    livePhysicalNetworks[handle] = net
                }
                val lp = runCatching { cm.getLinkProperties(net) }.getOrNull()
                capsByHandle[handle] = caps
                lpByHandle[handle] = lp
                val hasIpv6 = if (lp != null) {
                    hasGlobalUnicastIpv6Link(lp)
                } else {
                    underlyingNetworkTracker.knownHasIpv6(handle) ?: false
                }
                candidates.add(
                    WakeupPhysicalNetworkCandidate(
                        networkHandle = handle,
                        isVpnTransport = false,
                        hasInternetCapability = hasInternet,
                        isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                        isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                        isEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                        isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                        hasIpv6 = hasIpv6,
                    ),
                )
            }

            val best = selectBestWakeupPhysicalCandidate(
                candidates = candidates,
                currentActiveHandle = underlyingNetworkTracker.currentActiveHandle(),
            ) ?: return
            val targetNet = poolByHandle[best.networkHandle] ?: return
            val targetCaps = capsByHandle[best.networkHandle] ?: return
            val targetLp = lpByHandle[best.networkHandle]

            if (instanceSessionToken.get() != expectedToken ||
                activeNativeSessionToken.get() != expectedToken ||
                lifecycleCoordinator.isDestroyed ||
                lifecycleCoordinator.isRevokedForCurrentSession ||
                !isSessionRunningOrReconnecting()
            ) {
                return
            }

            // 3. Reconcile tracker & Rust state first in case physical handle/transport/IPv6 changed while asleep.
            applyCapabilitiesTransition(
                network = targetNet,
                caps = targetCaps,
                lp = targetLp,
                eventType = "NET_CAPS",
            )

            // 4. Wake Android NetworkMonitor out of exponential backoff if screen-off probes failed.
            runCatching { cm.reportNetworkConnectivity(targetNet, true) }
            if (vpnNetwork != null) {
                runCatching { cm.reportNetworkConnectivity(vpnNetwork, true) }
            }

            // 5. Losslessly pulse `null` (system default physical network) -> `[targetNet]` and inspect
            //    the actual Boolean return values so failures are logged and retried with bounded backoff.
            var applyResult: UnderlyingApplyResult? = null
            synchronized(underlyingApplyLock) {
                if (instanceSessionToken.get() == expectedToken &&
                    activeNativeSessionToken.get() == expectedToken &&
                    !lifecycleCoordinator.isDestroyed &&
                    !lifecycleCoordinator.isRevokedForCurrentSession &&
                    isSessionRunningOrReconnecting() &&
                    underlyingNetworkTracker.currentActiveHandle() == best.networkHandle
                ) {
                    applyResult = pulseUnderlyingNetworksOnce(
                        applyNull = { setUnderlyingNetworks(null) },
                        applyTarget = { setUnderlyingNetworks(arrayOf(targetNet)) },
                    )
                }
            }

            val result = applyResult ?: return
            publishUnderlyingApplyResult(result.succeeded)
            if (result.succeeded) {
                underlyingResyncRetryJob?.cancel()
                underlyingResyncRetryJob = null
                DebugLogManager.onPostSleepNetworkResynced(
                    screenOffDurationMs = screenOffDurationMs,
                    networkHandle = best.networkHandle,
                    isWifi = best.isWifi,
                    isCellular = best.isCellular,
                    isEthernet = best.isEthernet,
                    isValidated = best.isValidated,
                    hasIpv6 = best.hasIpv6,
                    resetApplied = result.resetApplied,
                    bindApplied = result.bindApplied,
                )
            } else {
                DebugLogManager.onUnderlyingNetworkResyncFailed(
                    reason = "screen-wake",
                    networkHandle = best.networkHandle,
                    resetApplied = result.resetApplied,
                    bindApplied = result.bindApplied,
                    attempt = 1,
                    willRetry = UNDERLYING_RESYNC_RETRY_DELAYS_MS.isNotEmpty(),
                    error = result.error,
                )
                scheduleBoundedUnderlyingResyncRetry(
                    expectedToken = expectedToken,
                    targetHandle = best.networkHandle,
                    targetNet = targetNet,
                    reason = "screen-wake",
                    pulseNullFirst = true,
                    wakeCandidate = best,
                    screenOffDurationMs = screenOffDurationMs,
                )
            }
        } finally {
            setUnderlyingResyncInProgress(false)
            refreshPassiveNetworkHealthQuick()
        }
    }

    private fun scheduleBoundedUnderlyingResyncRetry(
        expectedToken: Long,
        targetHandle: Long,
        targetNet: Network,
        reason: String,
        pulseNullFirst: Boolean,
        wakeCandidate: WakeupPhysicalNetworkCandidate? = null,
        screenOffDurationMs: Long = 0L,
    ) {
        if (expectedToken == 0L || targetHandle == 0L) return
        underlyingResyncRetryJob?.cancel()
        underlyingResyncRetryJob = serviceScope.launch {
            for ((idx, backoffMs) in UNDERLYING_RESYNC_RETRY_DELAYS_MS.withIndex()) {
                delay(backoffMs)
                if (!isActive ||
                    instanceSessionToken.get() != expectedToken ||
                    activeNativeSessionToken.get() != expectedToken ||
                    lifecycleCoordinator.isDestroyed ||
                    lifecycleCoordinator.isRevokedForCurrentSession ||
                    !isSessionRunningOrReconnecting() ||
                    underlyingNetworkTracker.currentActiveHandle() != targetHandle
                ) {
                    return@launch
                }
                val liveNet = livePhysicalNetworks[targetHandle] ?: targetNet
                var attemptResult: UnderlyingApplyResult? = null
                synchronized(underlyingApplyLock) {
                    if (instanceSessionToken.get() == expectedToken &&
                        activeNativeSessionToken.get() == expectedToken &&
                        !lifecycleCoordinator.isDestroyed &&
                        !lifecycleCoordinator.isRevokedForCurrentSession &&
                        isSessionRunningOrReconnecting() &&
                        underlyingNetworkTracker.currentActiveHandle() == targetHandle
                    ) {
                        attemptResult = if (pulseNullFirst) {
                            pulseUnderlyingNetworksOnce(
                                applyNull = { setUnderlyingNetworks(null) },
                                applyTarget = { setUnderlyingNetworks(arrayOf(liveNet)) },
                            )
                        } else {
                            applyUnderlyingNetworksOnce { setUnderlyingNetworks(arrayOf(liveNet)) }
                        }
                    }
                }
                val res = attemptResult ?: return@launch
                val attemptNumber = idx + 2
                publishUnderlyingApplyResult(res.succeeded)
                if (res.succeeded) {
                    if (wakeCandidate != null) {
                        DebugLogManager.onPostSleepNetworkResynced(
                            screenOffDurationMs = screenOffDurationMs,
                            networkHandle = wakeCandidate.networkHandle,
                            isWifi = wakeCandidate.isWifi,
                            isCellular = wakeCandidate.isCellular,
                            isEthernet = wakeCandidate.isEthernet,
                            isValidated = wakeCandidate.isValidated,
                            hasIpv6 = wakeCandidate.hasIpv6,
                            resetApplied = res.resetApplied,
                            bindApplied = res.bindApplied,
                        )
                    } else {
                        DebugLogManager.recordEvent(
                            "NET_WAKE_SYNC",
                            "reason=$reason handle=$targetHandle attempt=$attemptNumber bindOk=${res.bindApplied}",
                        )
                    }
                    refreshPassiveNetworkHealthQuick()
                    return@launch
                }
                val hasMoreRetries = idx < UNDERLYING_RESYNC_RETRY_DELAYS_MS.lastIndex
                DebugLogManager.onUnderlyingNetworkResyncFailed(
                    reason = reason,
                    networkHandle = targetHandle,
                    resetApplied = res.resetApplied,
                    bindApplied = res.bindApplied,
                    attempt = attemptNumber,
                    willRetry = hasMoreRetries,
                    error = res.error,
                )
            }
        }
    }

    private fun unregisterScreenStateObserver() {
        val rec = screenStateReceiver ?: return
        screenStateReceiver = null
        runCatching { unregisterReceiver(rec) }
    }

    private fun registerNetworkHandoffObserver() {
        val cm = getSystemService(ConnectivityManager::class.java)
        if (cm == null) {
            unregisterNetworkHandoffObserver()
            return
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val serviceRef = WeakReference(this@RustClashVpnService)
        networkCallbackLifecycle.register(
            createAndStartThread = { sharedNetworkCallbackThread },
            buildCallback = { registrationGen ->
                object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) {
                        runCatching {
                            val service = serviceRef.get() ?: return@runCatching
                            if (!service.networkCallbackLifecycle.isGenerationActive(registrationGen)) return@runCatching
                            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return@runCatching
                            val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
                            if (!service.networkCallbackLifecycle.isGenerationActive(registrationGen)) return@runCatching
                            service.applyCapabilitiesTransition(network, caps, lp, eventType = "NET_AVAILABLE")
                        }
                    }

                    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                        runCatching {
                            val service = serviceRef.get() ?: return@runCatching
                            if (!service.networkCallbackLifecycle.isGenerationActive(registrationGen)) return@runCatching
                            val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
                            if (!service.networkCallbackLifecycle.isGenerationActive(registrationGen)) return@runCatching
                            service.applyCapabilitiesTransition(network, caps, lp, eventType = "NET_CAPS")
                        }
                    }

                    override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                        runCatching {
                            val service = serviceRef.get() ?: return@runCatching
                            if (!service.networkCallbackLifecycle.isGenerationActive(registrationGen)) return@runCatching
                            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                            if (!service.networkCallbackLifecycle.isGenerationActive(registrationGen)) return@runCatching
                            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                                return@runCatching
                            }
                            if (caps != null) {
                                service.livePhysicalNetworks[network.networkHandle] = network
                            }
                            val hasIpv6 = hasGlobalUnicastIpv6Link(linkProperties)
                            val decision = service.underlyingNetworkTracker.onLinkPropertiesIpv6Changed(
                                networkHandle = network.networkHandle,
                                hasIpv6 = hasIpv6,
                            )
                            if (decision.notifyNative) {
                                val transport = when {
                                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "WIFI"
                                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "CELLULAR"
                                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ETHERNET"
                                    else -> if (decision.isWifi) "WIFI" else "CELLULAR"
                                }
                                DebugLogManager.onNetworkLinkIpv6Changed(
                                    context = service,
                                    networkHandle = network.networkHandle,
                                    transportLabel = transport,
                                    hasIpv6 = hasIpv6,
                                    handoffTriggered = decision.triggerSessionRecovery,
                                )
                            }
                            service.applyNetworkDecision(networkForHandle = network, decision = decision)
                        }
                    }

                    override fun onLost(network: Network) {
                        runCatching {
                            val service = serviceRef.get() ?: return@runCatching
                            if (!service.networkCallbackLifecycle.isGenerationActive(registrationGen)) return@runCatching
                            service.livePhysicalNetworks.remove(network.networkHandle)
                            val decision = service.underlyingNetworkTracker.onUnderlyingLost(network.networkHandle)
                            DebugLogManager.onNetworkLostObserved(
                                networkHandle = network.networkHandle,
                                lostActiveUnderlying = decision.triggerSessionRecovery,
                                fallbackHandle = decision.effectiveHandle,
                            )
                            service.applyNetworkDecision(networkForHandle = null, decision = decision)
                        }
                    }
                }
            },
            registerWithOs = { cb, thread ->
                val looper = thread.looper ?: return@register false
                val callbackHandler = Handler(looper)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    cm.registerBestMatchingNetworkCallback(request, cb, callbackHandler)
                } else {
                    cm.registerNetworkCallback(request, cb, callbackHandler)
                }
                true
            },
            unregisterWithOs = { cb ->
                cm.unregisterNetworkCallback(cb)
            },
            quitThread = {
                // Intentionally keep process-wide `sharedNetworkCallbackThread` alive to absorb
                // in-flight ConnectivityService Binder messages after unregisterNetworkCallback().
            },
        )
    }

    private fun applyCapabilitiesTransition(
        network: Network,
        caps: NetworkCapabilities,
        lp: LinkProperties?,
        eventType: String,
    ) {
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return
        }
        livePhysicalNetworks[network.networkHandle] = network
        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        val isEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        val isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val hasIpv6 = if (lp != null) {
            hasGlobalUnicastIpv6Link(lp)
        } else {
            underlyingNetworkTracker.knownHasIpv6(network.networkHandle) ?: false
        }
        val decision = underlyingNetworkTracker.onUnderlyingCandidate(
            networkHandle = network.networkHandle,
            isVpnTransport = false,
            isWifi = isWifi,
            isCellular = isCellular,
            isEthernet = isEthernet,
            isValidated = isValidated,
            hasIpv6 = hasIpv6,
        )
        DebugLogManager.onNetworkCandidateObserved(
            eventType = eventType,
            networkHandle = network.networkHandle,
            isWifi = isWifi,
            isCellular = isCellular,
            isEthernet = isEthernet,
            isValidated = isValidated,
            isNotMetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
            downBandwidthKbps = caps.linkDownstreamBandwidthKbps,
            upBandwidthKbps = caps.linkUpstreamBandwidthKbps,
            triggeredHandoff = decision.triggerSessionRecovery,
            hasIpv6 = hasIpv6,
        )
        applyNetworkDecision(networkForHandle = network, decision = decision)
    }

    private fun applyNetworkDecision(
        networkForHandle: Network?,
        decision: NetworkTransitionDecision,
    ) {
        publishUnderlyingLinkState(
            activeHandle = decision.effectiveHandle,
            isValidated = decision.isValidated,
        )
        var applyResult: UnderlyingApplyResult? = null
        var retryTargetNet: Network? = null
        val sessionToken = instanceSessionToken.get()
        if (decision.updateUnderlyingNetworks) {
            synchronized(underlyingApplyLock) {
                if (!lifecycleCoordinator.isDestroyed &&
                    !lifecycleCoordinator.isRevokedForCurrentSession &&
                    sessionToken != 0L &&
                    instanceSessionToken.get() == sessionToken &&
                    underlyingNetworkTracker.currentActiveHandle() == decision.effectiveHandle
                ) {
                    if (decision.effectiveHandle == 0L) {
                        applyResult = applyUnderlyingNetworksOnce { setUnderlyingNetworks(emptyArray()) }
                    } else {
                        val resolvedNet = livePhysicalNetworks[decision.effectiveHandle]
                            ?: networkForHandle?.takeIf { it.networkHandle == decision.effectiveHandle }
                        if (resolvedNet != null) {
                            retryTargetNet = resolvedNet
                            applyResult = applyUnderlyingNetworksOnce { setUnderlyingNetworks(arrayOf(resolvedNet)) }
                        }
                    }
                }
            }
        }
        applyResult?.let { res ->
            publishUnderlyingApplyResult(res.succeeded)
            if (res.succeeded) {
                underlyingResyncRetryJob?.cancel()
                underlyingResyncRetryJob = null
            } else {
                val canRetry = decision.effectiveHandle != 0L && retryTargetNet != null
                DebugLogManager.onUnderlyingNetworkResyncFailed(
                    reason = "handoff",
                    networkHandle = decision.effectiveHandle,
                    bindApplied = res.bindApplied,
                    attempt = 1,
                    willRetry = canRetry && UNDERLYING_RESYNC_RETRY_DELAYS_MS.isNotEmpty(),
                    error = res.error,
                )
                if (canRetry) {
                    scheduleBoundedUnderlyingResyncRetry(
                        expectedToken = sessionToken,
                        targetHandle = decision.effectiveHandle,
                        targetNet = retryTargetNet!!,
                        reason = "handoff",
                        pulseNullFirst = false,
                    )
                }
            }
        }
        if ((decision.notifyNative || decision.syncInitialBaselineToNative) && NativeBridge.isLoadedFast) {
            runCatching {
                NativeBridge.nativeNotifyNetworkChangedWithCaps(
                    decision.effectiveHandle,
                    decision.isWifi,
                    decision.hasIpv6,
                )
            }
        }
        if (decision.triggerSessionRecovery) {
            triggerPostWakeupOrHandoffRecovery(
                reason = "network-handoff",
                effectiveHandle = decision.effectiveHandle,
                isValidated = decision.isValidated,
            )
        }
        refreshPassiveNetworkHealthQuick()
    }

    private fun triggerPostWakeupOrHandoffRecovery(
        reason: String,
        effectiveHandle: Long,
        isValidated: Boolean = underlyingNetworkTracker.currentIsValidated(),
    ) {
        if (effectiveHandle == 0L) {
            stateTracker.onUnderlyingLost()
        } else {
            stateTracker.onNetworkHandoff()
            if (!isValidated || !lastUnderlyingApplySucceeded) {
                triggerBoundedWakeOrHandoffRecovery(reason = reason, effectiveHandle = effectiveHandle)
            }
        }
    }

    /**
     * Bounded event-driven wake/handoff recovery helper (screen-on ONLY, >= 30s cooldown,
     * never during screen-off/Doze). Nudges `ConnectivityManager.reportNetworkConnectivity`
     * without rebuilding the TUN interface.
     */
    private fun triggerBoundedWakeOrHandoffRecovery(
        reason: String,
        effectiveHandle: Long,
    ) {
        if (effectiveHandle == 0L) return
        val allowed = recoveryGuard.tryConsumeWakeHandoffRecovery(
            nowElapsedMs = SystemClock.elapsedRealtime(),
            isScreenInteractive = isScreenInteractive,
            isDeviceIdleDoze = isDeviceIdleDoze(),
        )
        if (!allowed) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val net = livePhysicalNetworks[effectiveHandle] ?: return
        runCatching { cm.reportNetworkConnectivity(net, true) }
        DebugLogManager.recordEvent(
            "NET_RECOVERY_PROBE",
            "reason=$reason handle=$effectiveHandle validated=${underlyingNetworkTracker.currentIsValidated()} applyOk=$lastUnderlyingApplySucceeded",
        )
    }

    private fun refreshPassiveNetworkHealthQuick() {
        val st = stateTracker.state
        if (st != VpnLifecycleState.RUNNING && st != VpnLifecycleState.RECONNECTING) {
            return
        }
        val currentRaw = latestStatusJson.takeIf { latestStatusUpdatedAtMs > 0L }
        evaluateAndPublishNetworkHealth(
            statusJson = currentRaw,
            isScreenInteractive = isScreenInteractive,
            isDeviceIdleDoze = isDeviceIdleDoze(),
            screenOffDurationMs = currentPostWakeScreenOffDurationMs(),
            isResyncInProgress = isUnderlyingResyncInProgress,
        )
    }

    /**
     * Bounded dead-TUN self-heal restart (max 1 auto-reestablish per 5 min cooldown, screen-on ONLY,
     * never during screen-off/Doze) invoked when native `fd_bridge` reports `tunAlive == false`.
     */
    private fun triggerBoundedTunSelfHealIfAllowed(expectedToken: Long) {
        if (expectedToken == 0L) return
        val allowed = recoveryGuard.tryConsumeTunSelfHeal(
            nowElapsedMs = SystemClock.elapsedRealtime(),
            isScreenInteractive = isScreenInteractive,
            isDeviceIdleDoze = isDeviceIdleDoze(),
            isSessionRunning = stateTracker.state == VpnLifecycleState.RUNNING,
            tunAlive = false,
        )
        if (!allowed) return
        DebugLogManager.recordEvent("TUN_SELF_HEAL", "tunAlive=false triggering bounded VPN tunnel re-establish")
        serviceScope.launch {
            sessionMutex.withLock {
                if (instanceSessionToken.get() != expectedToken ||
                    activeNativeSessionToken.get() != expectedToken ||
                    lifecycleCoordinator.isDestroyed ||
                    lifecycleCoordinator.isRevokedForCurrentSession ||
                    !isScreenInteractive ||
                    isDeviceIdleDoze()
                ) {
                    return@withLock
                }
                val cmdId = lifecycleCoordinator.lastDeliveredCommandId
                val nextEpoch = synchronized(notificationLock) {
                    val epoch = lifecycleCoordinator.onStartRequested(cmdId)
                    if (epoch != 0L) {
                        stateTracker.onStartRequested()
                    }
                    epoch
                }
                if (nextEpoch == 0L) {
                    return@withLock
                }
                startVpnSessionInternal(
                    demoMode = activeDemoMode,
                    startCommandId = cmdId,
                    startEpoch = nextEpoch,
                )
            }
        }
    }

    private fun unregisterNetworkHandoffObserver(markDestroyed: Boolean = false) {
        val cm = getSystemService(ConnectivityManager::class.java)
        networkCallbackLifecycle.unregister(
            markDestroyed = markDestroyed,
            unregisterWithOs = { cb ->
                cm?.unregisterNetworkCallback(cb)
            },
            quitThread = {
                // Intentionally keep process-wide `sharedNetworkCallbackThread` alive to absorb
                // in-flight ConnectivityService Binder messages after unregisterNetworkCallback().
            },
        )
        livePhysicalNetworks.clear()
    }

    private fun isSessionRunningOrReconnecting(): Boolean {
        val st = stateTracker.state
        return st == VpnLifecycleState.RUNNING || st == VpnLifecycleState.RECONNECTING
    }

    private fun startDebugSliceTicker() {
        debugSliceJob?.cancel()
        debugSliceJob = serviceScope.launch {
            var tickCount = 0
            while (isActive && isScreenInteractive && isSessionRunningOrReconnecting()) {
                delay(30_000L)
                if (!isScreenInteractive) {
                    break
                }
                if (stateTracker.state == VpnLifecycleState.RECONNECTING) {
                    // Reconnect-safe: stay alive across temporary underlying network loss
                    // and flush overdue slices once RUNNING & interactive or upon disconnect.
                    continue
                }
                if (!DebugLogManager.isEnabled(this@RustClashVpnService)) {
                    continue
                }
                tickCount++
                val intervalMs = DebugLogManager.getSliceIntervalSecs(this@RustClashVpnService) * 1000L
                if (DebugLogManager.currentWindowAgeMs() >= intervalMs) {
                    runCatching {
                        DebugLogManager.captureSlice(
                            context = this@RustClashVpnService,
                            stateDir = filesDir.absolutePath,
                            trigger = "periodic",
                        )
                    }
                } else if (tickCount % 4 == 0) {
                    runCatching {
                        DebugLogManager.inspectLiveHealthAndCaptureIfAnomalous(
                            context = this@RustClashVpnService,
                            stateDir = filesDir.absolutePath,
                        )
                    }
                }
            }
        }
    }

    private fun startNotificationTicker() {
        telemetryJob?.cancel()
        telemetryJob = serviceScope.launch {
            var lastTitle = ""
            var lastBody = ""
            var reportedTunDeadForToken = 0L
            while (isActive && isScreenInteractive && isSessionRunningOrReconnecting()) {
                val myToken = instanceSessionToken.get()
                if (myToken == 0L || activeNativeSessionToken.get() != myToken) {
                    break
                }
                if (stateTracker.state == VpnLifecycleState.RECONNECTING) {
                    val nextTitle = "RustClash 网络重连中…"
                    val nextBody = "正在等待底层物理网络恢复"
                    if (nextTitle != lastTitle || nextBody != lastBody) {
                        val posted = synchronized(notificationLock) {
                            if (canPostSessionNotification(
                                    coroutineActive = isActive,
                                    serviceDestroyed = lifecycleCoordinator.isDestroyed,
                                    instanceToken = instanceSessionToken.get(),
                                    activeGlobalToken = activeNativeSessionToken.get(),
                                    expectedToken = myToken,
                                    lifecycleState = stateTracker.state,
                                )
                            ) {
                                val nm = getSystemService(NotificationManager::class.java)
                                nm?.notify(
                                    NOTIFICATION_ID,
                                    buildNotification(title = nextTitle, body = nextBody),
                                )
                                true
                            } else {
                                false
                            }
                        }
                        if (posted) {
                            lastTitle = nextTitle
                            lastBody = nextBody
                        } else {
                            break
                        }
                    }
                    delay(5_000L)
                    continue
                }
                val nowMs = System.currentTimeMillis()
                val raw = if (shouldReuseFreshStatus(nowMs, latestStatusUpdatedAtMs)) {
                    latestStatusJson
                } else {
                    NativeBridge.nativeGetStatusJson().also { fresh ->
                        publishFreshStatusSnapshot(fresh, expectedToken = myToken, nowMs = nowMs)
                    }
                }
                if (!isActive ||
                    lifecycleCoordinator.isDestroyed ||
                    instanceSessionToken.get() != myToken ||
                    activeNativeSessionToken.get() != myToken ||
                    stateTracker.state != VpnLifecycleState.RUNNING
                ) {
                    break
                }
                var sessionEnded = false
                runCatching {
                    val obj = JSONObject(raw)
                    if (!obj.optBoolean("running", false)) {
                        return@runCatching
                    }
                    val health = evaluateAndPublishNetworkHealth(
                        statusJson = raw,
                        isScreenInteractive = isScreenInteractive,
                        isDeviceIdleDoze = isDeviceIdleDoze(),
                        screenOffDurationMs = currentPostWakeScreenOffDurationMs(),
                        isResyncInProgress = isUnderlyingResyncInProgress,
                    )
                    val tunAlive = if (obj.has("tunAlive") && !obj.isNull("tunAlive")) {
                        obj.optBoolean("tunAlive", true)
                    } else {
                        true
                    }
                    if (!tunAlive) {
                        if (reportedTunDeadForToken != myToken) {
                            reportedTunDeadForToken = myToken
                            val rxErr = obj.optString("lastRxError", "").ifBlank { "rx_thread_exited" }
                            DebugLogManager.recordEvent("TUN_DEAD", "tunAlive=false err=$rxErr")
                        }
                        triggerBoundedTunSelfHealIfAllowed(expectedToken = myToken)
                    }
                    val up = formatBytesPerSec(obj.optLong("upRate", 0L))
                    val down = formatBytesPerSec(obj.optLong("downRate", 0L))
                    val modeRaw = obj.optString("mode", "rule").lowercase()
                    val modeLabel = when (modeRaw) {
                        "global" -> "全局代理"
                        "direct" -> "全局直连"
                        else -> "智能分流"
                    }
                    val outbound = obj.optString("effectiveOutbound", "DIRECT")
                    val conns = obj.optInt("activeConnections", 0)
                    val (nextTitle, nextBody) = if (health == NetworkHealthState.TUN_ERROR) {
                        "RustClash 隧道异常 · $modeLabel" to "检测到 TUN 通道异常，正在恢复或请重新连接"
                    } else {
                        "RustClash 已连接 · $modeLabel" to "↓ $down  ↑ $up  ·  $outbound ($conns 活跃连接)"
                    }
                    synchronized(notificationLock) {
                        if (canPostSessionNotification(
                                coroutineActive = isActive,
                                serviceDestroyed = lifecycleCoordinator.isDestroyed,
                                instanceToken = instanceSessionToken.get(),
                                activeGlobalToken = activeNativeSessionToken.get(),
                                expectedToken = myToken,
                                lifecycleState = stateTracker.state,
                            )
                        ) {
                            activeOutboundLabel = outbound
                            if (nextTitle != lastTitle || nextBody != lastBody) {
                                lastTitle = nextTitle
                                lastBody = nextBody
                                val nm = getSystemService(NotificationManager::class.java)
                                nm?.notify(
                                    NOTIFICATION_ID,
                                    buildNotification(title = nextTitle, body = nextBody),
                                )
                            }
                        } else {
                            sessionEnded = true
                        }
                    }
                }
                if (sessionEnded) {
                    break
                }
                delay(5_000L)
            }
        }
    }

    override fun onRevoke() {
        // Intentionally do NOT call `super.onRevoke()`: AOSP `VpnService.onRevoke()` is not
        // `@CallSuper` and its entire implementation is an unconditional zero-arg `stopSelf()`
        // executed on a Binder thread. Calling it would prematurely trigger `onDestroy()` (cancelling
        // `serviceScope` mid-teardown) and bypass `stopSelfResult(capturedCommandId)`, killing a
        // newly started session on an Android-reused Service instance. Async `stopVpnSessionInternal`
        // -> `finalizeStopSession` -> `stopSelfResult(capturedCommandId)` exclusively owns teardown
        // and conditional service stop.
        val revokeResult = synchronized(notificationLock) {
            val res = lifecycleCoordinator.onRevokeRequested()
            if (res != null) {
                stateTracker.onSystemRevoked()
            }
            res
        }
        if (revokeResult == null) {
            return
        }
        RustClashTileService.requestTileSync(this)
        serviceScope.launch {
            sessionMutex.withLock {
                stopVpnSessionInternal(
                    revokedBySystem = true,
                    expectedEpoch = revokeResult.epoch,
                    stopStartId = revokeResult.capturedCommandId.takeIf { it > 0 },
                )
            }
        }
    }

    override fun onDestroy() {
        val currentRef = liveServiceInstance.get()
        if (currentRef?.get() === this) {
            liveServiceInstance.compareAndSet(currentRef, null)
        }
        val isRevoked = lifecycleCoordinator.isRevokedForCurrentSession
        lifecycleCoordinator.onDestroy()
        telemetryJob?.cancel()
        telemetryJob = null
        debugSliceJob?.cancel()
        debugSliceJob = null
        underlyingResyncRetryJob?.cancel()
        underlyingResyncRetryJob = null
        unregisterNetworkHandoffObserver(markDestroyed = true)
        unregisterScreenStateObserver()
        lastScreenOffElapsedMs = 0L
        underlyingNetworkTracker.reset()
        livePhysicalNetworks.clear()
        val tokenToStop = instanceSessionToken.getAndSet(0L)
        activeSessionEpoch = 0L
        engineRunningNative = false
        if (isCurrentOrIdleGlobalSession(tokenToStop)) {
            activeOutboundLabel = ""
            stateTracker.onStopped()
            clearFreshStatusSnapshot()
            resetNetworkHealthStateOnIdle()
            RustClashTileService.requestTileSync(this)
        }
        stopForegroundAndClearNotification()
        if (tokenToStop != 0L) {
            val appCtx = applicationContext
            val statePath = filesDir.absolutePath
            Thread {
                captureStoppingSliceOnce(
                    context = appCtx,
                    stateDir = statePath,
                    token = tokenToStop,
                    revokedBySystem = isRevoked,
                    trigger = if (isRevoked) "revoked" else "service-destroy",
                )
                synchronized(nativeLifecycleLock) {
                    if (activeNativeSessionToken.compareAndSet(tokenToStop, 0L) && NativeBridge.isLoadedFast) {
                        runCatching { NativeBridge.nativeStopVpn() }
                    }
                }
            }.start()
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private suspend fun stopVpnSessionInternal(
        revokedBySystem: Boolean,
        expectedEpoch: Long,
        stopStartId: Int? = null,
    ) {
        if (activeSessionEpoch > expectedEpoch) {
            return
        }
        val supersededAtEntry = synchronized(notificationLock) {
            val superseded = lifecycleCoordinator.isStopSupersededByNewerStart(expectedEpoch)
            if (!superseded) {
                if (revokedBySystem) {
                    if (lifecycleCoordinator.isRevokedForCurrentSession) {
                        stateTracker.onSystemRevoked()
                    }
                } else {
                    stateTracker.onStopRequested()
                }
            }
            superseded
        }

        val tokenToStop = instanceSessionToken.getAndSet(0L)
        activeSessionEpoch = 0L
        engineRunningNative = false
        cancelAndJoinTelemetryJob()
        debugSliceJob?.cancel()
        debugSliceJob = null
        underlyingResyncRetryJob?.cancel()
        underlyingResyncRetryJob = null
        unregisterNetworkHandoffObserver()
        unregisterScreenStateObserver()
        lastScreenOffElapsedMs = 0L
        underlyingNetworkTracker.reset()
        livePhysicalNetworks.clear()

        if (tokenToStop != 0L) {
            // Capture disconnect diagnostic slice BEFORE stopping native runtime so session stats are preserved!
            captureStoppingSliceOnce(
                context = this,
                stateDir = filesDir.absolutePath,
                token = tokenToStop,
                revokedBySystem = revokedBySystem,
                trigger = if (revokedBySystem) "revoked" else "disconnect",
            )
            synchronized(nativeLifecycleLock) {
                if (activeNativeSessionToken.compareAndSet(tokenToStop, 0L) && NativeBridge.isLoadedFast) {
                    runCatching { NativeBridge.nativeStopVpn() }
                }
            }
        }

        finalizeStopSession(
            notificationLock = notificationLock,
            coordinator = lifecycleCoordinator,
            stateTracker = stateTracker,
            expectedEpoch = expectedEpoch,
            supersededAtEntry = supersededAtEntry,
            stopStartId = stopStartId,
            isCurrentOrIdleGlobalSession = { isCurrentOrIdleGlobalSession(tokenToStop) },
            onClearSessionState = {
                activeOutboundLabel = ""
                clearFreshStatusSnapshot()
                resetNetworkHealthStateOnIdle()
            },
            stopForegroundAndClearNotification = { stopForegroundAndClearNotification() },
            requestTileSync = { RustClashTileService.requestTileSync(this) },
            stopSelfWithResult = { cmdId -> stopSelfResult(cmdId) },
        )
    }

    private fun promoteForeground(title: String, body: String): Boolean {
        val notification = buildNotification(title, body)
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        return runSafeServiceCall {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgType)
        }
    }

    private fun stopForegroundCompat() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            getString(R.string.vpn_notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_notification_channel_desc)
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
        DebugLogManager.ensureAnomalyNotificationChannel(this)
    }

    private fun createConfiguredVpnBuilder(
        sessionCfg: VpnSessionConfig,
        underlyingNetwork: Network?,
        perAppPlan: EffectivePerAppPlan,
        useSplitRoutes: Boolean,
    ): Builder {
        val builder = Builder()
            .setSession(sessionCfg.sessionName)
            .setMtu(sessionCfg.mtu)
            .addAddress(sessionCfg.ipv4Address, sessionCfg.ipv4PrefixLength)
            .addDnsServer(sessionCfg.dnsIpv4)

        if (sessionCfg.enableIpv6) {
            builder.addAddress(sessionCfg.ipv6Address, sessionCfg.ipv6PrefixLength)
        }
        if (useSplitRoutes) {
            applyVpnRoutes(builder, sessionCfg)
        } else {
            builder.addRoute("0.0.0.0", 0)
            if (sessionCfg.enableIpv6) {
                builder.addRoute("::", 0)
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        if (underlyingNetwork != null) {
            runCatching { builder.setUnderlyingNetworks(arrayOf(underlyingNetwork)) }
        }

        PerAppVpnPolicy.applyPackagesFailClosed(
            plan = perAppPlan,
            addAllowed = { pkg -> builder.addAllowedApplication(pkg) },
            addDisallowed = { pkg -> builder.addDisallowedApplication(pkg) },
        )
        return builder
    }

    private fun applyVpnRoutes(builder: Builder, sessionCfg: VpnSessionConfig) {
        val routePlan = VpnRoutePlanner.buildPlan(
            sessionCfg = sessionCfg,
            sdkInt = Build.VERSION.SDK_INT,
        )
        for (route in routePlan.includedIpv4) {
            builder.addRoute(route.address, route.prefixLength)
        }
        for (route in routePlan.includedIpv6) {
            builder.addRoute(route.address, route.prefixLength)
        }
    }

    private fun buildNotification(title: String, body: String): Notification {
        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(io.github.rustclashlabs.rustclash.R.drawable.ic_stat_rustclash_vpn)
            .setColor(0xFF059669.toInt())
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPendingIntent)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                getString(R.string.vpn_action_disconnect),
                stopPendingIntent,
            )
            .build()
    }
}
