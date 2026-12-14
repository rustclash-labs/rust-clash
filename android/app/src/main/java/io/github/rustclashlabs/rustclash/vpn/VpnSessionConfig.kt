package io.github.rustclashlabs.rustclash.vpn

import org.json.JSONObject
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong

enum class VpnLifecycleState {
    DISCONNECTED,
    PREPARING,
    STARTING,
    RUNNING,
    RECONNECTING,
    STOPPING,
    REVOKED,
    ERROR,
}

data class VpnSessionConfig(
    val sessionName: String = "RustClash",
    val mtu: Int = 1400,
    val ipv4Address: String = "198.18.0.1",
    val ipv4PrefixLength: Int = 15,
    val dnsIpv4: String = "198.19.255.254",
    val enableIpv6: Boolean = true,
    val ipv6Address: String = "fdfe:dcba:9876::1",
    val ipv6PrefixLength: Int = 126,
    val perAppMode: PerAppMode = PerAppMode.ALL_APPS,
    val selectedPackages: Set<String> = emptySet(),
    val demoMode: Boolean = false,
) {
    fun validated(): VpnSessionConfig {
        val safeMtu = mtu.coerceIn(1280, 9000)
        val safeV4Prefix = ipv4PrefixLength.coerceIn(8, 30)
        val safeV6Prefix = ipv6PrefixLength.coerceIn(64, 126)
        return copy(
            mtu = safeMtu,
            ipv4PrefixLength = safeV4Prefix,
            ipv6PrefixLength = safeV6Prefix,
        )
    }
}

data class CidrRoute(
    val address: String,
    val prefixLength: Int,
) {
    val cidr: String
        get() = "$address/$prefixLength"
}

data class VpnRoutePlan(
    val useExcludeRoutes: Boolean,
    val includedIpv4: List<CidrRoute>,
    val excludedIpv4: List<CidrRoute>,
    val includedIpv6: List<CidrRoute>,
    val excludedIpv6: List<CidrRoute>,
) {
    fun matchesTun(ip: String): Boolean = VpnRoutePlanner.matchesTun(ip, this)
}

/**
 * Pure-Kotlin VPN route planner that excludes private LAN, loopback, link-local, multicast,
 * Class E reserved, and limited-broadcast traffic from `tun0` while preserving Fake-IP
 * (`198.18.0.0/15`), TUN DNS (`198.19.255.254/32`), CGNAT (`100.64.0.0/10`), global unicast IPv6
 * (`2000::/3`), and TUN IPv6 (`fdfe:dcba:9876::/126`).
 *
 * Uses positive unicast CIDR `Builder.addRoute(...)` entries across all Android API levels
 * (API 26–37+). Unlike `Builder.excludeRoute(IpPrefix)` on API 33+, positive unicast routes never
 * pass loopback (`127.0.0.0/8`, `::1/128` — rejected by AOSP `VpnService.check()` with
 * `IllegalArgumentException("Bad address")`), unspecified (`0.0.0.0/8`, `::/128`), link-local
 * (`169.254.0.0/16`, `fe80::/10`), or multicast/broadcast (`224.0.0.0/3`, `ff00::/8`) prefixes to
 * `VpnService.Builder` or OEM `netd` `RTN_THROW` rules.
 */
object VpnRoutePlanner {
    const val API_TIRAMISU = 33

    /** Non-unicast IPv4 blocks that can never be added to `VpnService.Builder` under any config. */
    val NON_ROUTABLE_IPV4_PREFIXES: List<CidrRoute> = listOf(
        CidrRoute("0.0.0.0", 8),
        CidrRoute("127.0.0.0", 8),
        CidrRoute("224.0.0.0", 3),
    )

    /** Private LAN + link-local IPv4 blocks bypassed from `tun0` unless overlapped by custom TUN/DNS. */
    val PRIVATE_LAN_IPV4_PREFIXES: List<CidrRoute> = listOf(
        CidrRoute("10.0.0.0", 8),
        CidrRoute("169.254.0.0", 16),
        CidrRoute("172.16.0.0", 12),
        CidrRoute("192.168.0.0", 16),
    )

    val EXCLUDED_IPV4_PREFIXES: List<CidrRoute> = listOf(
        CidrRoute("0.0.0.0", 8),
        CidrRoute("10.0.0.0", 8),
        CidrRoute("127.0.0.0", 8),
        CidrRoute("169.254.0.0", 16),
        CidrRoute("172.16.0.0", 12),
        CidrRoute("192.168.0.0", 16),
        CidrRoute("224.0.0.0", 3),
    )

    val INCLUDED_IPV6_PREFIXES: List<CidrRoute> = listOf(
        CidrRoute("2000::", 3),
    )

    @Suppress("UNUSED_PARAMETER")
    fun buildPlan(
        sessionCfg: VpnSessionConfig,
        sdkInt: Int,
    ): VpnRoutePlan {
        val cfg = sessionCfg.validated()
        val protectedIpv4 = buildList {
            canonicalizeIpv4Cidr(cfg.ipv4Address, cfg.ipv4PrefixLength)?.let { add(it) }
            canonicalizeIpv4Cidr(cfg.dnsIpv4, 32)?.let { add(it) }
        }
        val effectivePrivateExclusions = if (protectedIpv4.isEmpty()) {
            PRIVATE_LAN_IPV4_PREFIXES
        } else {
            subtractIpv4Cidrs(PRIVATE_LAN_IPV4_PREFIXES, protectedIpv4)
        }
        val effectiveExcludedIpv4 = NON_ROUTABLE_IPV4_PREFIXES + effectivePrivateExclusions
        val includedIpv4 = computeIpv4IncludedRoutesExcluding(effectiveExcludedIpv4)
            .filter { isValidVpnBuilderRoute(it) }

        val tunIpv6 = if (cfg.enableIpv6) {
            canonicalizeIpv6Cidr(cfg.ipv6Address, cfg.ipv6PrefixLength)
        } else {
            null
        }
        val includedIpv6 = if (cfg.enableIpv6) {
            buildList {
                addAll(INCLUDED_IPV6_PREFIXES)
                if (tunIpv6 != null && none { inc ->
                        inc.prefixLength <= tunIpv6.prefixLength && ipv6CidrsOverlap(inc, tunIpv6)
                    }
                ) {
                    add(tunIpv6)
                }
            }.filter { isValidVpnBuilderRoute(it) }
        } else {
            emptyList()
        }

        return VpnRoutePlan(
            useExcludeRoutes = false,
            includedIpv4 = includedIpv4,
            excludedIpv4 = emptyList(),
            includedIpv6 = includedIpv6,
            excludedIpv6 = emptyList(),
        )
    }

    /**
     * Validates a candidate `CidrRoute` against AOSP `android.net.VpnService.check()` and
     * `IpPrefix` invariants so `Builder.addRoute` can never throw `IllegalArgumentException("Bad address")`.
     */
    fun isValidVpnBuilderRoute(route: CidrRoute): Boolean {
        val addr = runCatching { InetAddress.getByName(route.address.trim()) }.getOrNull() ?: return false
        if (addr.isLoopbackAddress) {
            return false
        }
        return if (addr is Inet6Address) {
            if (route.prefixLength !in 0..128) return false
            if (route.prefixLength > 0 &&
                (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isMulticastAddress)
            ) {
                return false
            }
            val canonical = canonicalizeIpv6Cidr(route.address, route.prefixLength) ?: return false
            val canonicalBytes = parseIpv6Bytes(canonical.address) ?: return false
            addr.address.contentEquals(canonicalBytes)
        } else {
            if (route.prefixLength !in 0..32) return false
            if (route.prefixLength > 0 &&
                (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isMulticastAddress)
            ) {
                return false
            }
            val canonical = canonicalizeIpv4Cidr(route.address, route.prefixLength) ?: return false
            canonical.address == route.address.trim() && canonical.prefixLength == route.prefixLength
        }
    }

    fun computeIpv4IncludedRoutesExcluding(excluded: List<CidrRoute>): List<CidrRoute> =
        subtractIpv4Cidrs(listOf(CidrRoute("0.0.0.0", 0)), excluded)

    fun subtractIpv4Cidrs(
        base: List<CidrRoute>,
        excluded: List<CidrRoute>,
    ): List<CidrRoute> {
        val excludedRanges = mergeIpv4Ranges(
            excluded.mapNotNull { cidrToIpv4Range(it) },
        )
        val out = ArrayList<CidrRoute>(32)
        for (route in base) {
            val addr = parseIpv4ToUInt(route.address) ?: continue
            val prefixLen = route.prefixLength.coerceIn(0, 32)
            val netStart = ipv4NetworkStart(addr, prefixLen)
            subtractIpv4Trie(
                nodeAddr = netStart,
                prefixLen = prefixLen,
                excludedRanges = excludedRanges,
                out = out,
            )
        }
        return out
    }

    fun matchesTun(ip: String, plan: VpnRoutePlan): Boolean {
        val trimmed = ip.trim()
        val v4 = parseIpv4ToUInt(trimmed)
        if (v4 != null) {
            val bestIncluded = plan.includedIpv4
                .filter { ipv4MatchesCidr(v4, it) }
                .maxOfOrNull { it.prefixLength }
                ?: return false
            val bestExcluded = plan.excludedIpv4
                .filter { ipv4MatchesCidr(v4, it) }
                .maxOfOrNull { it.prefixLength }
                ?: return true
            return bestIncluded > bestExcluded
        }

        val v6Bytes = parseIpv6Bytes(trimmed) ?: return false
        val bestIncluded = plan.includedIpv6
            .filter { ipv6MatchesCidr(v6Bytes, it) }
            .maxOfOrNull { it.prefixLength }
            ?: return false
        val bestExcluded = plan.excludedIpv6
            .filter { ipv6MatchesCidr(v6Bytes, it) }
            .maxOfOrNull { it.prefixLength }
            ?: return true
        return bestIncluded > bestExcluded
    }

    private fun subtractIpv4Trie(
        nodeAddr: UInt,
        prefixLen: Int,
        excludedRanges: List<UIntRange>,
        out: MutableList<CidrRoute>,
    ) {
        val nodeStart = nodeAddr
        val nodeEnd = if (prefixLen == 0) {
            0xFFFF_FFFFu
        } else {
            nodeAddr or ((1u shl (32 - prefixLen)) - 1u)
        }
        if (excludedRanges.any { it.first <= nodeStart && nodeEnd <= it.last }) {
            return
        }
        if (excludedRanges.none { it.first <= nodeEnd && nodeStart <= it.last }) {
            out.add(CidrRoute(uintToIpv4(nodeStart), prefixLen))
            return
        }
        if (prefixLen < 32) {
            val nextPrefix = prefixLen + 1
            val rightBit = 1u shl (31 - prefixLen)
            subtractIpv4Trie(nodeStart, nextPrefix, excludedRanges, out)
            subtractIpv4Trie(nodeStart or rightBit, nextPrefix, excludedRanges, out)
        }
    }

    private fun mergeIpv4Ranges(ranges: List<UIntRange>): List<UIntRange> {
        if (ranges.size <= 1) return ranges
        val sorted = ranges.sortedBy { it.first }
        val merged = ArrayList<UIntRange>(sorted.size)
        var curStart = sorted[0].first
        var curEnd = sorted[0].last
        for (i in 1 until sorted.size) {
            val next = sorted[i]
            if (next.first <= curEnd || (curEnd < 0xFFFF_FFFFu && next.first == curEnd + 1u)) {
                if (next.last > curEnd) {
                    curEnd = next.last
                }
            } else {
                merged.add(curStart..curEnd)
                curStart = next.first
                curEnd = next.last
            }
        }
        merged.add(curStart..curEnd)
        return merged
    }

    internal fun canonicalizeIpv4Cidr(address: String, prefixLength: Int): CidrRoute? {
        val addr = parseIpv4ToUInt(address) ?: return null
        val clamped = prefixLength.coerceIn(0, 32)
        return CidrRoute(uintToIpv4(ipv4NetworkStart(addr, clamped)), clamped)
    }

    internal fun cidrToIpv4Range(route: CidrRoute): UIntRange? {
        val addr = parseIpv4ToUInt(route.address) ?: return null
        val clamped = route.prefixLength.coerceIn(0, 32)
        if (clamped == 0) {
            return 0u..0xFFFF_FFFFu
        }
        val hostMask = (1u shl (32 - clamped)) - 1u
        val start = addr and hostMask.inv()
        val end = start or hostMask
        return start..end
    }

    internal fun ipv4NetworkStart(addr: UInt, prefixLength: Int): UInt {
        val clamped = prefixLength.coerceIn(0, 32)
        if (clamped == 0) return 0u
        val hostMask = (1u shl (32 - clamped)) - 1u
        return addr and hostMask.inv()
    }

    internal fun ipv4MatchesCidr(addr: UInt, route: CidrRoute): Boolean {
        val range = cidrToIpv4Range(route) ?: return false
        return addr in range
    }

    internal fun parseIpv4ToUInt(ip: String): UInt? {
        val trimmed = ip.trim()
        if (trimmed.isEmpty() || ':' in trimmed) return null
        val parts = trimmed.split('.')
        if (parts.size != 4) return null
        var acc = 0u
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) {
                return null
            }
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            acc = (acc shl 8) or octet.toUInt()
        }
        return acc
    }

    internal fun uintToIpv4(value: UInt): String {
        val b0 = (value shr 24) and 0xFFu
        val b1 = (value shr 16) and 0xFFu
        val b2 = (value shr 8) and 0xFFu
        val b3 = value and 0xFFu
        return "$b0.$b1.$b2.$b3"
    }

    internal fun canonicalizeIpv6Cidr(address: String, prefixLength: Int): CidrRoute? {
        val raw = parseIpv6Bytes(address)?.copyOf() ?: return null
        val clamped = prefixLength.coerceIn(0, 128)
        val fullBytes = clamped / 8
        val remBits = clamped % 8
        if (fullBytes < raw.size) {
            if (remBits > 0) {
                val mask = (0xFF shl (8 - remBits)) and 0xFF
                raw[fullBytes] = (raw[fullBytes].toInt() and mask).toByte()
                for (i in (fullBytes + 1) until raw.size) {
                    raw[i] = 0
                }
            } else {
                for (i in fullBytes until raw.size) {
                    raw[i] = 0
                }
            }
        }
        val masked = runCatching { InetAddress.getByAddress(null, raw) }.getOrNull() ?: return null
        return CidrRoute(masked.hostAddress ?: address.trim(), clamped)
    }

    internal fun parseIpv6Bytes(ip: String): ByteArray? {
        val clean = ip.trim().removeSurrounding("[", "]")
        if (!clean.contains(':')) return null
        val parsed = runCatching { InetAddress.getByName(clean) }.getOrNull() as? Inet6Address ?: return null
        val bytes = parsed.address
        return if (bytes.size == 16) bytes else null
    }

    internal fun ipv6MatchesCidr(addrBytes: ByteArray, route: CidrRoute): Boolean {
        val routeBytes = parseIpv6Bytes(route.address) ?: return false
        return ipv6PrefixEquals(addrBytes, routeBytes, route.prefixLength.coerceIn(0, 128))
    }

    internal fun ipv6CidrsOverlap(a: CidrRoute, b: CidrRoute): Boolean {
        val aBytes = parseIpv6Bytes(a.address) ?: return false
        val bBytes = parseIpv6Bytes(b.address) ?: return false
        val commonBits = minOf(a.prefixLength.coerceIn(0, 128), b.prefixLength.coerceIn(0, 128))
        return ipv6PrefixEquals(aBytes, bBytes, commonBits)
    }

    private fun ipv6PrefixEquals(a: ByteArray, b: ByteArray, prefixBits: Int): Boolean {
        if (a.size != 16 || b.size != 16) return false
        val fullBytes = prefixBits / 8
        for (i in 0 until fullBytes) {
            if (a[i] != b[i]) return false
        }
        val remBits = prefixBits % 8
        if (remBits > 0) {
            val mask = (0xFF shl (8 - remBits)) and 0xFF
            if ((a[fullBytes].toInt() and mask) != (b[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }
}


data class NetworkTransitionDecision(
    val updateUnderlyingNetworks: Boolean,
    val triggerSessionRecovery: Boolean,
    val notifyNative: Boolean,
    val effectiveHandle: Long,
    val isWifi: Boolean,
    val hasIpv6: Boolean = true,
    val syncInitialBaselineToNative: Boolean = false,
    val isValidated: Boolean = true,
) {
    companion object {
        val IGNORE = NetworkTransitionDecision(
            updateUnderlyingNetworks = false,
            triggerSessionRecovery = false,
            notifyNative = false,
            effectiveHandle = 0L,
            isWifi = false,
            hasIpv6 = false,
            syncInitialBaselineToNative = false,
            isValidated = false,
        )
    }
}

/**
 * Deduplicates noisy Android `ConnectivityManager.NetworkCallback.onCapabilitiesChanged` RSSI/bandwidth
 * callbacks while deterministically ranking physical `NOT_VPN` networks (Ethernet > Wi-Fi > Cellular,
 * validated > unvalidated) and tracking per-link global IPv6 and validation availability across API 26–35+.
 */
class UnderlyingNetworkTracker(
    @Volatile private var singleBestMatchingMode: Boolean = false,
) {
    companion object {
        const val MASK_WIFI = 1 shl 0
        const val MASK_CELLULAR = 1 shl 1
        const val MASK_ETHERNET = 1 shl 2
    }

    private data class CandidateEntry(
        val handle: Long,
        val isWifi: Boolean,
        val isCellular: Boolean,
        val isEthernet: Boolean,
        val isValidated: Boolean,
        val hasIpv6: Boolean,
    ) {
        val transportMask: Int
            get() {
                var mask = 0
                if (isWifi) mask = mask or MASK_WIFI
                if (isCellular) mask = mask or MASK_CELLULAR
                if (isEthernet) mask = mask or MASK_ETHERNET
                return mask
            }

        val transportPriority: Int
            get() = when {
                isEthernet -> 3
                isWifi -> 2
                isCellular -> 1
                else -> 0
            }
    }

    private val candidates = LinkedHashMap<Long, CandidateEntry>()
    private val pendingIpv6ByHandle = HashMap<Long, Boolean>()
    private var hasBaseline = false
    private var activeHandle: Long = 0L
    private var activeTransportMask: Int = 0
    private var activeIsWifi: Boolean = false
    private var activeHasIpv6: Boolean = true
    private var activeIsValidated: Boolean = false

    @Synchronized
    fun setSingleBestMatchingMode(enabled: Boolean) {
        singleBestMatchingMode = enabled
    }

    @Synchronized
    fun reset() {
        candidates.clear()
        pendingIpv6ByHandle.clear()
        hasBaseline = false
        activeHandle = 0L
        activeTransportMask = 0
        activeIsWifi = false
        activeHasIpv6 = true
        activeIsValidated = false
    }

    @Synchronized
    fun knownHasIpv6(networkHandle: Long): Boolean? =
        candidates[networkHandle]?.hasIpv6 ?: pendingIpv6ByHandle[networkHandle]

    @Synchronized
    fun onUnderlyingCandidate(
        networkHandle: Long,
        isVpnTransport: Boolean,
        isWifi: Boolean,
        isCellular: Boolean,
        isEthernet: Boolean = false,
    ): NetworkTransitionDecision {
        if (isVpnTransport || networkHandle == 0L) {
            return currentNoOpDecision()
        }
        val inheritedIpv6 = candidates[networkHandle]?.hasIpv6 ?: pendingIpv6ByHandle[networkHandle] ?: true
        // Legacy 5-parameter callers observe a single OS-selected default/best network stream where
        // a new handle supersedes the prior handle before late `onLost(oldHandle)` arrives.
        candidates.keys.retainAll(setOf(networkHandle))
        return onUnderlyingCandidate(
            networkHandle = networkHandle,
            isVpnTransport = false,
            isWifi = isWifi,
            isCellular = isCellular,
            isEthernet = isEthernet,
            isValidated = true,
            hasIpv6 = inheritedIpv6,
        )
    }

    @Synchronized
    fun onUnderlyingCandidate(
        networkHandle: Long,
        isVpnTransport: Boolean,
        isWifi: Boolean,
        isCellular: Boolean,
        isEthernet: Boolean = false,
        isValidated: Boolean,
        hasIpv6: Boolean,
    ): NetworkTransitionDecision {
        if (isVpnTransport || networkHandle == 0L) {
            return currentNoOpDecision()
        }
        if (singleBestMatchingMode) {
            candidates.keys.retainAll(setOf(networkHandle))
        }
        pendingIpv6ByHandle[networkHandle] = hasIpv6
        candidates[networkHandle] = CandidateEntry(
            handle = networkHandle,
            isWifi = isWifi,
            isCellular = isCellular,
            isEthernet = isEthernet,
            isValidated = isValidated,
            hasIpv6 = hasIpv6,
        )
        return evaluateBestCandidate()
    }

    @Synchronized
    fun onLinkPropertiesIpv6Changed(
        networkHandle: Long,
        hasIpv6: Boolean,
    ): NetworkTransitionDecision {
        if (networkHandle == 0L) {
            return currentNoOpDecision()
        }
        pendingIpv6ByHandle[networkHandle] = hasIpv6
        val existing = candidates[networkHandle] ?: return currentNoOpDecision()
        if (existing.hasIpv6 == hasIpv6) {
            return currentNoOpDecision()
        }
        candidates[networkHandle] = existing.copy(hasIpv6 = hasIpv6)
        return evaluateBestCandidate()
    }

    @Synchronized
    fun onNetworkLost(networkHandle: Long): NetworkTransitionDecision =
        onUnderlyingLost(networkHandle)

    @Synchronized
    fun onUnderlyingLost(networkHandle: Long): NetworkTransitionDecision {
        candidates.remove(networkHandle)
        pendingIpv6ByHandle.remove(networkHandle)
        if (!hasBaseline) {
            return currentNoOpDecision()
        }

        val best = selectBestCandidate()
        if (best != null) {
            if (best.handle == activeHandle) {
                // Lost a lower-priority or already-superseded network while active handle stays best.
                activeIsValidated = best.isValidated
                return currentNoOpDecision()
            }
            activeHandle = best.handle
            activeTransportMask = best.transportMask
            activeIsWifi = best.isWifi
            activeHasIpv6 = best.hasIpv6
            activeIsValidated = best.isValidated
            return NetworkTransitionDecision(
                updateUnderlyingNetworks = true,
                triggerSessionRecovery = true,
                notifyNative = true,
                effectiveHandle = best.handle,
                isWifi = best.isWifi,
                hasIpv6 = best.hasIpv6,
                syncInitialBaselineToNative = false,
                isValidated = best.isValidated,
            )
        }

        if (activeHandle != networkHandle) {
            return currentNoOpDecision()
        }
        activeHandle = 0L
        activeTransportMask = 0
        activeIsWifi = false
        activeHasIpv6 = false
        activeIsValidated = false
        return NetworkTransitionDecision(
            updateUnderlyingNetworks = true,
            triggerSessionRecovery = true,
            notifyNative = true,
            effectiveHandle = 0L,
            isWifi = false,
            hasIpv6 = false,
            syncInitialBaselineToNative = false,
            isValidated = false,
        )
    }

    private fun evaluateBestCandidate(): NetworkTransitionDecision {
        val best = selectBestCandidate() ?: return currentNoOpDecision()
        val bestWifi = best.isWifi
        val bestMask = best.transportMask

        if (!hasBaseline) {
            hasBaseline = true
            activeHandle = best.handle
            activeTransportMask = bestMask
            activeIsWifi = bestWifi
            activeHasIpv6 = best.hasIpv6
            activeIsValidated = best.isValidated
            // Initial network registration on VPN startup: bind underlying network & baseline in Rust
            // without gratuitously tearing down brand-new sockets.
            return NetworkTransitionDecision(
                updateUnderlyingNetworks = true,
                triggerSessionRecovery = false,
                notifyNative = true,
                effectiveHandle = best.handle,
                isWifi = bestWifi,
                hasIpv6 = best.hasIpv6,
                syncInitialBaselineToNative = true,
                isValidated = best.isValidated,
            )
        }

        if (best.handle != activeHandle || bestWifi != activeIsWifi || bestMask != activeTransportMask) {
            val handleChanged = best.handle != activeHandle
            activeHandle = best.handle
            activeTransportMask = bestMask
            activeIsWifi = bestWifi
            activeHasIpv6 = best.hasIpv6
            activeIsValidated = best.isValidated
            return NetworkTransitionDecision(
                updateUnderlyingNetworks = handleChanged,
                triggerSessionRecovery = true,
                notifyNative = true,
                effectiveHandle = best.handle,
                isWifi = bestWifi,
                hasIpv6 = best.hasIpv6,
                syncInitialBaselineToNative = false,
                isValidated = best.isValidated,
            )
        }

        activeIsValidated = best.isValidated

        if (best.hasIpv6 != activeHasIpv6) {
            val lostIpv6 = activeHasIpv6 && !best.hasIpv6
            activeHasIpv6 = best.hasIpv6
            return NetworkTransitionDecision(
                updateUnderlyingNetworks = false,
                triggerSessionRecovery = lostIpv6,
                notifyNative = true,
                effectiveHandle = best.handle,
                isWifi = bestWifi,
                hasIpv6 = best.hasIpv6,
                syncInitialBaselineToNative = false,
                isValidated = best.isValidated,
            )
        }

        return currentNoOpDecision()
    }

    private fun selectBestCandidate(): CandidateEntry? {
        var best: CandidateEntry? = null
        for (entry in candidates.values) {
            val current = best
            if (current == null || isHigherPriority(entry, current)) {
                best = entry
            }
        }
        return best
    }

    private fun isHigherPriority(challenger: CandidateEntry, incumbent: CandidateEntry): Boolean {
        if (challenger.isValidated != incumbent.isValidated) {
            return challenger.isValidated
        }
        if (challenger.transportPriority != incumbent.transportPriority) {
            return challenger.transportPriority > incumbent.transportPriority
        }
        if (incumbent.handle == activeHandle) {
            return false
        }
        if (challenger.handle == activeHandle) {
            return true
        }
        return false
    }

    @Synchronized
    fun currentActiveHandle(): Long = activeHandle

    @Synchronized
    fun currentIsValidated(): Boolean = activeHandle != 0L && activeIsValidated

    @Synchronized
    fun currentIsWifi(): Boolean = activeHandle != 0L && activeIsWifi

    @Synchronized
    fun currentHasIpv6(): Boolean = activeHandle != 0L && activeHasIpv6

    private fun currentNoOpDecision(): NetworkTransitionDecision = NetworkTransitionDecision(
        updateUnderlyingNetworks = false,
        triggerSessionRecovery = false,
        notifyNative = false,
        effectiveHandle = activeHandle,
        isWifi = activeIsWifi,
        hasIpv6 = if (activeHandle == 0L) false else activeHasIpv6,
        syncInitialBaselineToNative = false,
        isValidated = activeHandle != 0L && activeIsValidated,
    )
}

internal const val POST_SLEEP_UNDERLYING_RESYNC_MIN_SCREEN_OFF_MS: Long = 180_000L

internal data class WakeupPhysicalNetworkCandidate(
    val networkHandle: Long,
    val isVpnTransport: Boolean,
    val hasInternetCapability: Boolean,
    val isWifi: Boolean,
    val isCellular: Boolean,
    val isEthernet: Boolean,
    val isValidated: Boolean,
    val hasIpv6: Boolean,
) {
    val transportPriority: Int
        get() = when {
            isEthernet -> 3
            isWifi -> 2
            isCellular -> 1
            else -> 0
        }
}

/**
 * Decides whether `ACTION_SCREEN_ON` should actively re-query physical `NOT_VPN` networks, wake
 * Android's `NetworkMonitor`, and pulse `VpnService.setUnderlyingNetworks(null -> [bestNet])` so
 * OEM-frozen apps (such as Telegram stuck in `WaitingForNetwork` after MagicOS/Doze 30m UID cuts)
 * receive fresh `ConnectivityService` state without needing a manual VPN restart.
 *
 * Short everyday lock/unlock cycles (`< 3 min`) while an active underlying handle is present skip
 * extra Binder work; any `>= 3 min` sleep or missing active handle (`0L`) triggers resync.
 */
internal fun shouldResyncUnderlyingOnScreenWake(
    lastScreenOffElapsedMs: Long,
    nowElapsedMs: Long,
    currentEffectiveHandle: Long,
    minScreenOffDurationMs: Long = POST_SLEEP_UNDERLYING_RESYNC_MIN_SCREEN_OFF_MS,
): Boolean {
    if (currentEffectiveHandle == 0L) {
        return true
    }
    if (lastScreenOffElapsedMs <= 0L || nowElapsedMs < lastScreenOffElapsedMs) {
        return false
    }
    return (nowElapsedMs - lastScreenOffElapsedMs) >= minScreenOffDurationMs
}

/**
 * Deterministically picks the single highest-priority live physical `NOT_VPN` network on wakeup
 * (validated > unvalidated, Ethernet > Wi-Fi > Cellular > Other, preserving [currentActiveHandle]
 * on ties) so `singleBestMatchingMode` (`API 31+`) is never clobbered by lower-priority links.
 */
internal fun selectBestWakeupPhysicalCandidate(
    candidates: Iterable<WakeupPhysicalNetworkCandidate>,
    currentActiveHandle: Long,
): WakeupPhysicalNetworkCandidate? {
    var best: WakeupPhysicalNetworkCandidate? = null
    for (entry in candidates) {
        if (entry.networkHandle == 0L || entry.isVpnTransport || !entry.hasInternetCapability) {
            continue
        }
        val incumbent = best
        if (incumbent == null || isHigherWakeupPriority(entry, incumbent, currentActiveHandle)) {
            best = entry
        }
    }
    return best
}

private fun isHigherWakeupPriority(
    challenger: WakeupPhysicalNetworkCandidate,
    incumbent: WakeupPhysicalNetworkCandidate,
    currentActiveHandle: Long,
): Boolean {
    if (challenger.isValidated != incumbent.isValidated) {
        return challenger.isValidated
    }
    if (challenger.transportPriority != incumbent.transportPriority) {
        return challenger.transportPriority > incumbent.transportPriority
    }
    if (incumbent.networkHandle == currentActiveHandle) {
        return false
    }
    if (challenger.networkHandle == currentActiveHandle) {
        return true
    }
    return false
}

/**
 * Lean passive network-health overlay separating VPN lifecycle state from actual data-plane usability.
 *
 * UI surfaces 3 primary health outcomes (`HEALTHY`, `DEGRADED_PROXY`, `NO_INTERNET`/`TUN_ERROR`)
 * plus brief `CHECKING` during startup or active underlying-network resync, driven by zero-battery
 * passive signals.
 */
enum class NetworkHealthState {
    HEALTHY,
    CHECKING,
    DEGRADED_PROXY,
    NO_INTERNET,
    TUN_ERROR,
}

/**
 * Pure passive input signals for [evaluateNetworkHealth].
 */
data class NetworkHealthSignals(
    val vpnState: VpnLifecycleState = VpnLifecycleState.RUNNING,
    val tunAlive: Boolean = true,
    val protectFailuresDelta: Long = 0L,
    val activeHandle: Long = 1L,
    val isUnderlyingValidated: Boolean = true,
    val lastUnderlyingApplySucceeded: Boolean = true,
    val recentDirectAttempts: Long = 0L,
    val recentDirectFailures: Long = 0L,
    val consecutiveDirectFailures: Int = 0,
    val recentDnsFailures: Long = 0L,
    val recentProxyAttempts: Long = 0L,
    val recentProxyFailures: Long = 0L,
    val consecutiveProxyFailures: Int = 0,
    val isScreenInteractive: Boolean = true,
    val isDeviceIdleDoze: Boolean = false,
    val screenOffDurationMs: Long = 0L,
    val hasOsFirewallEpermEvidence: Boolean = false,
    val isResyncInProgress: Boolean = false,
)

internal const val NETWORK_HEALTH_PROLONGED_SCREEN_OFF_MS: Long = 15L * 60_000L
internal const val WAKE_HANDOFF_RECOVERY_COOLDOWN_MS: Long = 30_000L
internal const val TUN_SELF_HEAL_COOLDOWN_MS: Long = 5L * 60_000L

/**
 * Pure, zero-battery passive network health evaluator.
 *
 * Precedence:
 * 1. Idle/disconnected states -> [NetworkHealthState.HEALTHY]; preparing/starting -> [NetworkHealthState.CHECKING].
 * 2. Local TUN / socket-protect fault (`!tunAlive || protectFailuresDelta > 0`) -> [NetworkHealthState.TUN_ERROR].
 * 3. Missing physical network (`activeHandle == 0L`) -> [NetworkHealthState.NO_INTERNET].
 * 4. Brief active resync in progress -> [NetworkHealthState.CHECKING].
 * 5. Unvalidated physical link (`!isUnderlyingValidated`, e.g. captive portal / dead link) or
 *    systemic DIRECT + DNS failure (respecting PR #62/#63 screen-off/Doze/EPERM guards) -> [NetworkHealthState.NO_INTERNET].
 * 6. Physical/direct healthy (`isUnderlyingValidated && directHealthy`) while proxy failures exceed
 *    threshold (`consecutiveProxyFailures >= 3` or `>= 50%` fail rate with `>= 4` recent attempts,
 *    respecting screen-off/Doze/OEM-freeze suppression) -> [NetworkHealthState.DEGRADED_PROXY].
 * 7. Default -> [NetworkHealthState.HEALTHY].
 */
fun evaluateNetworkHealth(signals: NetworkHealthSignals): NetworkHealthState {
    when (signals.vpnState) {
        VpnLifecycleState.DISCONNECTED,
        VpnLifecycleState.STOPPING,
        -> return NetworkHealthState.HEALTHY

        VpnLifecycleState.PREPARING,
        VpnLifecycleState.STARTING,
        -> return NetworkHealthState.CHECKING

        VpnLifecycleState.REVOKED,
        VpnLifecycleState.ERROR,
        -> return if (!signals.tunAlive || signals.protectFailuresDelta > 0L) {
            NetworkHealthState.TUN_ERROR
        } else {
            NetworkHealthState.HEALTHY
        }

        VpnLifecycleState.RUNNING,
        VpnLifecycleState.RECONNECTING,
        -> Unit
    }

    // 1. Local TUN liveness or socket-protect failure always takes precedence.
    if (!signals.tunAlive || signals.protectFailuresDelta > 0L) {
        return NetworkHealthState.TUN_ERROR
    }

    // 2. No physical underlying network bound (e.g. airplane mode / total Wi-Fi+cellular drop).
    if (signals.activeHandle == 0L) {
        return NetworkHealthState.NO_INTERNET
    }

    // 3. Brief checking state while wake/handoff underlying resync is actively executing.
    if (signals.isResyncInProgress) {
        return NetworkHealthState.CHECKING
    }

    // 4. Unvalidated physical link (captive portal or dead upstream router) — never mask as HEALTHY.
    if (!signals.isUnderlyingValidated) {
        return NetworkHealthState.NO_INTERNET
    }

    val isSleepOrDozeSuppressed = !signals.isScreenInteractive || signals.isDeviceIdleDoze
    val isProlongedScreenOff = signals.screenOffDurationMs >= NETWORK_HEALTH_PROLONGED_SCREEN_OFF_MS
    val isPostSleepEpermFreeze = signals.hasOsFirewallEpermEvidence &&
        (isSleepOrDozeSuppressed || isProlongedScreenOff)

    val directHighFailRatio = signals.recentDirectAttempts >= 4L &&
        signals.recentDirectFailures >= 3L &&
        (signals.recentDirectFailures * 100L) >= (signals.recentDirectAttempts * 50L)
    val directSystemicFailure = signals.consecutiveDirectFailures >= 3 || directHighFailRatio
    val dnsSystemicFailure = signals.recentDnsFailures >= 2L
    val systemicDirectAndDnsFailure = directSystemicFailure && dnsSystemicFailure

    // PR #62/#63 OEM background UID firewall suppression: prolonged screen-off (>= 15m) with
    // diluted DIRECT failures (>= 15% over >= 8 conns) or kernel EPERM must NOT false-alarm.
    val directDilutedFreezeFailure =
        (signals.recentDirectFailures >= 8L &&
            signals.recentDirectAttempts >= 8L &&
            (signals.recentDirectFailures * 100L) >= (signals.recentDirectAttempts * 15L)) ||
            (signals.recentDirectFailures >= 5L && signals.hasOsFirewallEpermEvidence)

    if (!isSleepOrDozeSuppressed && !isPostSleepEpermFreeze && systemicDirectAndDnsFailure) {
        return NetworkHealthState.NO_INTERNET
    }

    val suppressProxyForOemFreeze = isSleepOrDozeSuppressed ||
        isPostSleepEpermFreeze ||
        (isProlongedScreenOff && (directSystemicFailure || directDilutedFreezeFailure))

    val directHealthy = !directSystemicFailure && !dnsSystemicFailure && !directDilutedFreezeFailure
    val proxyHighFailRate = signals.recentProxyAttempts >= 4L &&
        signals.recentProxyFailures >= 3L &&
        (signals.recentProxyFailures * 100L) >= (signals.recentProxyAttempts * 50L)
    val proxyDegraded = signals.consecutiveProxyFailures >= 3 || proxyHighFailRate

    if (!suppressProxyForOemFreeze && signals.isUnderlyingValidated && directHealthy && proxyDegraded) {
        return NetworkHealthState.DEGRADED_PROXY
    }

    return NetworkHealthState.HEALTHY
}

/**
 * Combines Android-side underlying-network & power state with `android_status_json_core` JSON
 * (`tunAlive`, `lastNetworkHandle`, `protectFailures`, and rolling `recent*` / `passiveHealth`
 * counters) into [NetworkHealthSignals]. Gracefully defaults absent fields for backward compatibility.
 */
fun parseNetworkHealthSignalsFromStatusJson(
    rawStatusJson: String?,
    vpnState: VpnLifecycleState,
    activeHandleOverride: Long? = null,
    isUnderlyingValidated: Boolean = true,
    lastUnderlyingApplySucceeded: Boolean = true,
    protectFailuresBaseline: Long = 0L,
    isScreenInteractive: Boolean = true,
    isDeviceIdleDoze: Boolean = false,
    screenOffDurationMs: Long = 0L,
    hasOsFirewallEpermEvidence: Boolean = false,
    isResyncInProgress: Boolean = false,
): NetworkHealthSignals {
    val obj = if (!rawStatusJson.isNullOrBlank()) {
        runCatching { JSONObject(rawStatusJson) }.getOrNull()
    } else {
        null
    }
    val passiveObj = obj?.optJSONObject("passiveHealth") ?: obj?.optJSONObject("passive_health")

    fun readLong(vararg keys: String, defaultValue: Long = 0L): Long {
        for (k in keys) {
            if (obj != null && obj.has(k) && !obj.isNull(k)) {
                return obj.optLong(k, defaultValue).coerceAtLeast(0L)
            }
            if (passiveObj != null && passiveObj.has(k) && !passiveObj.isNull(k)) {
                return passiveObj.optLong(k, defaultValue).coerceAtLeast(0L)
            }
        }
        return defaultValue
    }

    fun readInt(vararg keys: String, defaultValue: Int = 0): Int =
        readLong(*keys, defaultValue = defaultValue.toLong()).toInt()

    val tunAlive = if (obj != null && obj.has("tunAlive") && !obj.isNull("tunAlive")) {
        obj.optBoolean("tunAlive", true)
    } else if (obj != null && obj.has("tun_alive") && !obj.isNull("tun_alive")) {
        obj.optBoolean("tun_alive", true)
    } else {
        true
    }

    val nativeProtectFailures = readLong("protectFailures", "protect_failures", defaultValue = 0L)
    val effectiveBaseline = if (nativeProtectFailures < protectFailuresBaseline) 0L else protectFailuresBaseline
    val protectFailuresDelta = (nativeProtectFailures - effectiveBaseline).coerceAtLeast(0L)

    val nativeHandle = if (obj != null && obj.has("lastNetworkHandle") && !obj.isNull("lastNetworkHandle")) {
        obj.optLong("lastNetworkHandle", -1L).takeIf { it >= 0L }
    } else if (obj != null && obj.has("last_network_handle") && !obj.isNull("last_network_handle")) {
        obj.optLong("last_network_handle", -1L).takeIf { it >= 0L }
    } else {
        null
    }
    val effectiveHandle = when {
        activeHandleOverride != null -> activeHandleOverride
        nativeHandle != null -> nativeHandle
        else -> 1L
    }

    val jsonEperm = obj?.optBoolean("hasOsFirewallEpermEvidence", false) == true ||
        passiveObj?.optBoolean("hasOsFirewallEpermEvidence", false) == true ||
        passiveObj?.optBoolean("has_os_firewall_eperm_evidence", false) == true

    return NetworkHealthSignals(
        vpnState = vpnState,
        tunAlive = tunAlive,
        protectFailuresDelta = protectFailuresDelta,
        activeHandle = effectiveHandle,
        isUnderlyingValidated = isUnderlyingValidated,
        lastUnderlyingApplySucceeded = lastUnderlyingApplySucceeded,
        recentDirectAttempts = readLong("recentDirectAttempts", "directAttempts", "direct_attempts"),
        recentDirectFailures = readLong("recentDirectFailures", "directFailures", "direct_failures"),
        consecutiveDirectFailures = readInt("consecutiveDirectFailures", "consecutive_direct_failures"),
        recentDnsFailures = readLong("recentDnsFailures", "dnsFailures", "dns_failures"),
        recentProxyAttempts = readLong("recentProxyAttempts", "proxyAttempts", "proxy_attempts"),
        recentProxyFailures = readLong("recentProxyFailures", "proxyFailures", "proxy_failures"),
        consecutiveProxyFailures = readInt("consecutiveProxyFailures", "consecutive_proxy_failures"),
        isScreenInteractive = isScreenInteractive,
        isDeviceIdleDoze = isDeviceIdleDoze,
        screenOffDurationMs = screenOffDurationMs,
        hasOsFirewallEpermEvidence = hasOsFirewallEpermEvidence || jsonEperm,
        isResyncInProgress = isResyncInProgress,
    )
}

/**
 * Thread-safe stateful holder combining passive status JSON snapshots with Android lifecycle/network
 * signals to track [NetworkHealthState] cleanly across polls without duplicate delta drift.
 */
class NetworkHealthTracker(
    initialState: NetworkHealthState = NetworkHealthState.HEALTHY,
) {
    @Volatile
    var currentState: NetworkHealthState = initialState
        private set

    @Volatile
    var lastTunAlive: Boolean = true
        private set

    @Volatile
    var lastObservedProtectFailures: Long = 0L
        private set

    private var protectFailuresBaseline: Long = 0L

    @Synchronized
    fun resetSession(initialState: NetworkHealthState = NetworkHealthState.CHECKING) {
        currentState = initialState
        lastTunAlive = true
        lastObservedProtectFailures = 0L
        protectFailuresBaseline = 0L
    }

    @Synchronized
    fun updateState(state: NetworkHealthState): NetworkHealthState {
        currentState = state
        return state
    }

    @Synchronized
    fun evaluateAndRecord(signals: NetworkHealthSignals): NetworkHealthState {
        lastTunAlive = signals.tunAlive
        val next = evaluateNetworkHealth(signals)
        currentState = next
        return next
    }

    @Synchronized
    fun evaluateStatusJsonAndRecord(
        rawStatusJson: String?,
        vpnState: VpnLifecycleState,
        activeHandleOverride: Long? = null,
        isUnderlyingValidated: Boolean = true,
        lastUnderlyingApplySucceeded: Boolean = true,
        isScreenInteractive: Boolean = true,
        isDeviceIdleDoze: Boolean = false,
        screenOffDurationMs: Long = 0L,
        hasOsFirewallEpermEvidence: Boolean = false,
        isResyncInProgress: Boolean = false,
    ): NetworkHealthState {
        val obj = if (!rawStatusJson.isNullOrBlank()) {
            runCatching { JSONObject(rawStatusJson) }.getOrNull()
        } else {
            null
        }
        val rawProtectFails = when {
            obj != null && obj.has("protectFailures") && !obj.isNull("protectFailures") ->
                obj.optLong("protectFailures", 0L).coerceAtLeast(0L)
            obj != null && obj.has("protect_failures") && !obj.isNull("protect_failures") ->
                obj.optLong("protect_failures", 0L).coerceAtLeast(0L)
            else -> 0L
        }
        if (rawProtectFails < protectFailuresBaseline) {
            protectFailuresBaseline = 0L
        }
        lastObservedProtectFailures = rawProtectFails
        val signals = parseNetworkHealthSignalsFromStatusJson(
            rawStatusJson = rawStatusJson,
            vpnState = vpnState,
            activeHandleOverride = activeHandleOverride,
            isUnderlyingValidated = isUnderlyingValidated,
            lastUnderlyingApplySucceeded = lastUnderlyingApplySucceeded,
            protectFailuresBaseline = protectFailuresBaseline,
            isScreenInteractive = isScreenInteractive,
            isDeviceIdleDoze = isDeviceIdleDoze,
            screenOffDurationMs = screenOffDurationMs,
            hasOsFirewallEpermEvidence = hasOsFirewallEpermEvidence,
            isResyncInProgress = isResyncInProgress,
        )
        return evaluateAndRecord(signals)
    }
}

/**
 * Pure cooldown gate enforcing strict bounds on event-driven wake/handoff recovery (`>= 30s`,
 * screen-on ONLY, never during screen-off/Doze) and dead-TUN self-heal restarts (max 1 auto-reestablish
 * per 5 minutes, screen-on ONLY) to guarantee zero battery thrashing.
 */
class VpnRecoveryGuard(
    private val wakeHandoffCooldownMs: Long = WAKE_HANDOFF_RECOVERY_COOLDOWN_MS,
    private val tunSelfHealCooldownMs: Long = TUN_SELF_HEAL_COOLDOWN_MS,
) {
    private var lastWakeHandoffRecoveryElapsedMs: Long = 0L
    private var lastTunSelfHealElapsedMs: Long = 0L

    @Synchronized
    fun tryConsumeWakeHandoffRecovery(
        nowElapsedMs: Long,
        isScreenInteractive: Boolean,
        isDeviceIdleDoze: Boolean,
    ): Boolean {
        if (!isScreenInteractive || isDeviceIdleDoze || nowElapsedMs <= 0L) {
            return false
        }
        if (lastWakeHandoffRecoveryElapsedMs > 0L &&
            nowElapsedMs >= lastWakeHandoffRecoveryElapsedMs &&
            (nowElapsedMs - lastWakeHandoffRecoveryElapsedMs) < wakeHandoffCooldownMs
        ) {
            return false
        }
        lastWakeHandoffRecoveryElapsedMs = nowElapsedMs
        return true
    }

    @Synchronized
    fun tryConsumeTunSelfHeal(
        nowElapsedMs: Long,
        isScreenInteractive: Boolean,
        isDeviceIdleDoze: Boolean,
        isSessionRunning: Boolean,
        tunAlive: Boolean,
    ): Boolean {
        if (tunAlive || !isSessionRunning || !isScreenInteractive || isDeviceIdleDoze || nowElapsedMs <= 0L) {
            return false
        }
        if (lastTunSelfHealElapsedMs > 0L &&
            nowElapsedMs >= lastTunSelfHealElapsedMs &&
            (nowElapsedMs - lastTunSelfHealElapsedMs) < tunSelfHealCooldownMs
        ) {
            return false
        }
        lastTunSelfHealElapsedMs = nowElapsedMs
        return true
    }

    @Synchronized
    fun resetWakeCooldown() {
        lastWakeHandoffRecoveryElapsedMs = 0L
    }

    @Synchronized
    fun resetAll() {
        lastWakeHandoffRecoveryElapsedMs = 0L
        lastTunSelfHealElapsedMs = 0L
    }
}

/**
 * Deterministic state machine tracking `RustClashVpnService` transitions for UI & JUnit tests.
 */
class VpnStateTracker(initial: VpnLifecycleState = VpnLifecycleState.DISCONNECTED) {
    @Volatile
    var state: VpnLifecycleState = initial
        private set

    @Volatile
    var lastError: String? = null
        private set

    @Volatile
    var activeUnderlyingHandle: Long = 0L
        private set

    @Volatile
    var isUnderlyingValidated: Boolean = true
        private set

    @Volatile
    var lastUnderlyingApplySucceeded: Boolean = true
        private set

    @Volatile
    var networkHealthState: NetworkHealthState = NetworkHealthState.HEALTHY
        private set

    @Synchronized
    fun onPrepareRequested() {
        state = VpnLifecycleState.PREPARING
        lastError = null
        networkHealthState = NetworkHealthState.CHECKING
    }

    @Synchronized
    fun onStartRequested() {
        state = VpnLifecycleState.STARTING
        lastError = null
        lastUnderlyingApplySucceeded = true
        networkHealthState = NetworkHealthState.CHECKING
    }

    @Synchronized
    fun onRunning() {
        state = VpnLifecycleState.RUNNING
        lastError = null
        if (networkHealthState == NetworkHealthState.CHECKING) {
            networkHealthState = if (activeUnderlyingHandle != 0L && !isUnderlyingValidated) {
                NetworkHealthState.NO_INTERNET
            } else {
                NetworkHealthState.HEALTHY
            }
        }
    }

    @Synchronized
    fun onUnderlyingNetworkStateChanged(activeHandle: Long, isValidated: Boolean) {
        activeUnderlyingHandle = activeHandle
        isUnderlyingValidated = activeHandle != 0L && isValidated
    }

    @Synchronized
    fun onUnderlyingApplyResult(succeeded: Boolean) {
        lastUnderlyingApplySucceeded = succeeded
    }

    @Synchronized
    fun onNetworkHealthChanged(health: NetworkHealthState) {
        networkHealthState = health
    }

    @Synchronized
    fun onUnderlyingLost() {
        activeUnderlyingHandle = 0L
        isUnderlyingValidated = false
        if (state == VpnLifecycleState.RUNNING) {
            state = VpnLifecycleState.RECONNECTING
            networkHealthState = NetworkHealthState.NO_INTERNET
        }
    }

    @Synchronized
    fun onNetworkHandoff() {
        if (state == VpnLifecycleState.RUNNING || state == VpnLifecycleState.RECONNECTING) {
            state = VpnLifecycleState.RUNNING
        }
    }

    @Synchronized
    fun onStopRequested() {
        if (state != VpnLifecycleState.DISCONNECTED &&
            state != VpnLifecycleState.REVOKED &&
            state != VpnLifecycleState.ERROR
        ) {
            state = VpnLifecycleState.STOPPING
        }
    }

    @Synchronized
    fun onStopped() {
        if (state != VpnLifecycleState.REVOKED && state != VpnLifecycleState.ERROR) {
            state = VpnLifecycleState.DISCONNECTED
        }
        activeUnderlyingHandle = 0L
        isUnderlyingValidated = true
        lastUnderlyingApplySucceeded = true
        networkHealthState = NetworkHealthState.HEALTHY
    }

    @Synchronized
    fun onSystemRevoked() {
        state = VpnLifecycleState.REVOKED
        lastError = "VPN 连接权限已被系统或其他 VPN 应用接管撤销"
        activeUnderlyingHandle = 0L
        isUnderlyingValidated = true
        networkHealthState = NetworkHealthState.HEALTHY
    }

    @Synchronized
    fun onError(message: String) {
        state = VpnLifecycleState.ERROR
        lastError = message
        networkHealthState = NetworkHealthState.HEALTHY
    }

    @Synchronized
    fun clearError() {
        lastError = null
        if (state == VpnLifecycleState.ERROR || state == VpnLifecycleState.REVOKED) {
            state = VpnLifecycleState.DISCONNECTED
        }
        lastUnderlyingApplySucceeded = true
        networkHealthState = NetworkHealthState.HEALTHY
    }
}

data class RevokeRequestResult(
    val epoch: Long,
    val capturedCommandId: Int,
)

/**
 * Thread-safe monotonic-epoch lifecycle coordinator for `RustClashVpnService`.
 *
 * Separates permanent `serviceDestroyed` (set ONLY in `Service.onDestroy()`) from per-session
 * `onRevoke()` events so that an Android-reused `RustClashVpnService` instance recovers cleanly
 * when a new `ACTION_START_VPN` arrives after `onRevoke()` before `onDestroy()`.
 */
class VpnServiceLifecycleCoordinator {
    private val lock = Any()
    private val lifecycleEpoch = AtomicLong(0L)
    private val lastRevokedEpoch = AtomicLong(0L)

    @Volatile
    private var serviceDestroyed: Boolean = false

    @Volatile
    private var latestStartEpoch: Long = 0L

    @Volatile
    private var latestStopOrRevokeEpoch: Long = 0L

    @Volatile
    private var latestStartCommandId: Int = 0

    @Volatile
    private var latestStopCommandId: Int = 0

    @Volatile
    private var latestDeliveredCommandId: Int = 0

    @Volatile
    private var revokedSinceLastStart: Boolean = false

    val currentEpoch: Long
        get() = lifecycleEpoch.get()

    val isDestroyed: Boolean
        get() = serviceDestroyed

    val isRevokedForCurrentSession: Boolean
        get() = revokedSinceLastStart

    val lastRevokeEpoch: Long
        get() = lastRevokedEpoch.get()

    val lastDeliveredCommandId: Int
        get() = latestDeliveredCommandId

    /**
     * Records any delivered `Service.onStartCommand` `startId` so `onRevoke()` teardown can pass
     * an exact command ID to `stopSelfResult(capturedCommandId)` instead of unconditional `stopSelf()`.
     */
    fun recordDeliveredCommandId(startId: Int) = synchronized(lock) {
        if (startId > latestDeliveredCommandId) {
            latestDeliveredCommandId = startId
        }
    }

    /**
     * Records a new `ACTION_START_VPN` / `SERVICE_INTERFACE` start request.
     * Increments `lifecycleEpoch` and resets per-session revocation so a reused service instance
     * recovers cleanly after `onRevoke()`.
     * Returns the assigned monotonic `startEpoch`, or `0L` if the service is permanently destroyed.
     */
    fun onStartRequested(startCommandId: Int): Long = synchronized(lock) {
        if (startCommandId > latestDeliveredCommandId) {
            latestDeliveredCommandId = startCommandId
        }
        if (serviceDestroyed) {
            return 0L
        }
        val epoch = lifecycleEpoch.incrementAndGet()
        latestStartEpoch = epoch
        latestStartCommandId = startCommandId
        revokedSinceLastStart = false
        epoch
    }

    /**
     * Marks a start request aborted before entering the session worker (e.g., Android 12–15 FGS
     * promotion rejected in `onStartCommand`) so older stops do not mistake it for an active start.
     */
    fun onStartAbortedBeforeLaunch(startEpoch: Long) = synchronized(lock) {
        if (startEpoch > 0L && latestStartEpoch == startEpoch) {
            val epoch = lifecycleEpoch.incrementAndGet()
            latestStopOrRevokeEpoch = epoch
        }
    }

    /**
     * Records an explicit `ACTION_STOP_VPN` command and advances `lifecycleEpoch`.
     */
    fun onStopRequested(stopCommandId: Int): Long = synchronized(lock) {
        if (stopCommandId > latestDeliveredCommandId) {
            latestDeliveredCommandId = stopCommandId
        }
        val epoch = lifecycleEpoch.incrementAndGet()
        latestStopOrRevokeEpoch = epoch
        latestStopCommandId = stopCommandId
        epoch
    }

    /**
     * Records Android `VpnService.onRevoke()`.
     * Deduplicated per session (not permanently across the entire Service lifetime): repeated
     * `onRevoke()` callbacks for the same session return `null`, whereas a subsequent `onRevoke()`
     * after a new `onStartRequested()` succeeds and returns a fresh epoch together with the latest
     * delivered `onStartCommand` ID.
     */
    fun onRevokeRequested(): RevokeRequestResult? = synchronized(lock) {
        if (serviceDestroyed || revokedSinceLastStart) {
            return null
        }
        val epoch = lifecycleEpoch.incrementAndGet()
        lastRevokedEpoch.set(epoch)
        latestStopOrRevokeEpoch = epoch
        revokedSinceLastStart = true
        RevokeRequestResult(
            epoch = epoch,
            capturedCommandId = latestDeliveredCommandId,
        )
    }

    /**
     * Marks this service instance permanently destroyed (`Service.onDestroy()`).
     */
    fun onDestroy(): Long = synchronized(lock) {
        serviceDestroyed = true
        val epoch = lifecycleEpoch.incrementAndGet()
        latestStopOrRevokeEpoch = epoch
        epoch
    }

    /**
     * True when a start worker for `(startEpoch, startCommandId)` has been superseded by a newer
     * start, cancelled by a stop/revoke, or invalidated by `onDestroy()`.
     */
    fun isStartSupersededOrCancelled(
        startEpoch: Long,
        startCommandId: Int,
        scopeActive: Boolean = true,
    ): Boolean = synchronized(lock) {
        !scopeActive ||
            serviceDestroyed ||
            startEpoch <= 0L ||
            revokedSinceLastStart ||
            lastRevokedEpoch.get() > startEpoch ||
            latestStopOrRevokeEpoch > startEpoch ||
            latestStartEpoch > startEpoch ||
            latestStopCommandId > startCommandId ||
            latestStartCommandId > startCommandId
    }

    /**
     * True when a newer `ACTION_START_VPN` has superseded `epoch` and has not itself been
     * cancelled/revoked/destroyed.
     */
    fun hasPendingNewerStart(epoch: Long): Boolean = synchronized(lock) {
        !serviceDestroyed &&
            latestStartEpoch > epoch &&
            latestStartEpoch > latestStopOrRevokeEpoch &&
            !revokedSinceLastStart
    }

    /**
     * True when a stop or revoke for `expectedEpoch` has been superseded by a newer active
     * (non-aborted, non-revoked) start request.
     */
    fun isStopSupersededByNewerStart(expectedEpoch: Long): Boolean = synchronized(lock) {
        !serviceDestroyed &&
            latestStartEpoch > expectedEpoch &&
            latestStartEpoch > latestStopOrRevokeEpoch &&
            !revokedSinceLastStart
    }

    /**
     * True when a failed or aborted start `(startEpoch, startCommandId)` should finalize
     * foreground notification and service shutdown without clobbering a newer pending start.
     */
    fun shouldFinalizeFailedOrAbortedStart(
        startEpoch: Long,
        startCommandId: Int,
    ): Boolean = synchronized(lock) {
        !hasPendingNewerStart(startEpoch) && latestStartCommandId <= startCommandId
    }
}
