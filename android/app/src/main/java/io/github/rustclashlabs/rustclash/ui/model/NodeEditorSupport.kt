package io.github.rustclashlabs.rustclash.ui.model

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/**
 * Pure-JVM form hydration, validation, and JSON payload assembly for [io.github.rustclashlabs.rustclash.ui.screens.NodeEditorDialog].
 *
 * Centralizes create, in-place edit, and clone-and-edit semantics so credential redaction
 * preservation (VLESS+Encryption PQ keys, REALITY `pbk`/`sid`/`spider-x`, TUIC `reduce-rtt`,
 * WS `ws-opts`, etc.) is verified directly by JVM unit tests.
 */
object NodeEditorSupport {
    const val REDACTED_SECRET = "***REDACTED***"
    const val NIL_UUID = "00000000-0000-0000-0000-000000000000"

    val SUPPORTED_PROTOCOLS: List<Pair<String, String>> = listOf(
        "vless" to "VLESS",
        "vmess" to "VMess",
        "ss" to "SS",
        "trojan" to "Trojan",
        "hysteria2" to "Hy2",
        "tuic" to "TUIC",
        "anytls" to "AnyTLS",
        "naive" to "Naive",
        "socks5" to "SOCKS5",
        "http" to "HTTP",
    )

    private val SS_AND_VMESS_DEFAULT_CIPHERS = setOf(
        "aes-256-gcm",
        "auto",
        "aes-128-gcm",
        "chacha20-poly1305",
        "chacha20-ietf-poly1305",
    )

    private val VMESS_ALLOWED_CIPHERS = setOf(
        "auto",
        "aes-128-gcm",
        "chacha20-poly1305",
        "none",
        "zero",
    )

    data class NodeEditorDraft(
        val selectedProto: String = "vless",
        val name: String = "",
        val server: String = "",
        val portText: String = "443",
        val username: String = "",
        val secret: String = "",
        val tuicPassword: String = "",
        val cipherOrEnc: String = "none",
        val vlessFlow: String = "",
        val vlessReality: Boolean = false,
        val realityPublicKey: String = "",
        val realityShortId: String = "",
        val realitySpiderX: String = "",
        val clientFingerprint: String = "chrome",
        val hy2Ports: String = "",
        val hy2ObfsEnabled: Boolean = false,
        val hy2ObfsPassword: String = "",
        val hy2Up: String = "",
        val hy2Down: String = "",
        val tuicUdpRelayMode: String = "native",
        val tuicCongestion: String = "bbr",
        val tuicZeroRtt: Boolean = false,
        val naiveProtocol: String = "https",
        val naivePadding: Boolean = true,
        val naiveUdpOverTcp: Boolean = false,
        val naiveUotVersion: Int = 1,
        val naiveConcurrencyText: String = "1",
        val naiveCongestion: String = "bbr",
        val transportNet: String = "tcp",
        val wsPath: String = "/ws",
        val wsHost: String = "",
        val maxEarlyDataText: String = "0",
        val sni: String = "",
        val alpnText: String = "",
        val tlsEnabled: Boolean = true,
        val udpEnabled: Boolean = true,
        val skipCertVerify: Boolean = false,
    )

    sealed class NodeBuildResult {
        data class Success(val json: JSONObject) : NodeBuildResult()
        data class ValidationError(val message: String) : NodeBuildResult()
    }

    fun normalizeProtocol(raw: String?): String? =
        raw?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }?.let {
            when (it) {
                "socks" -> "socks5"
                "hy2" -> "hysteria2"
                "naiveproxy" -> "naive"
                else -> it
            }
        }

    fun parseRawJson(node: ProxyNodeItem?): JSONObject? =
        node?.rawRedactedJson
            ?.takeIf { it.isNotBlank() }
            ?.let { raw -> runCatching { JSONObject(raw) }.getOrNull() }

    /**
     * Generates a non-colliding clone node name matching Rust core's `-copy`, `-copy-2`, ... scheme.
     */
    fun suggestCloneNodeName(
        sourceName: String,
        existingNames: Collection<String>,
    ): String {
        val base = sourceName.trim().ifEmpty { "node" }
        val taken = existingNames.mapTo(HashSet()) { it.trim() }
        val primary = "$base-copy"
        if (primary !in taken) {
            return primary
        }
        var suffix = 2
        while (true) {
            val candidate = "$base-copy-$suffix"
            if (candidate !in taken) {
                return candidate
            }
            suffix++
        }
    }

    fun hasRedactedVlessEncryption(existingNode: ProxyNodeItem?): Boolean {
        if (existingNode == null) return false
        if (existingNode.encryption == REDACTED_SECRET) return true
        val raw = parseRawJson(existingNode) ?: return false
        return raw.optString("encryption", "") == REDACTED_SECRET
    }

    private fun extractRealitySpiderX(existingNode: ProxyNodeItem?, existingRawObj: JSONObject?): String {
        val ro = existingRawObj?.optJSONObject("reality-opts")
            ?: existingRawObj?.optJSONObject("reality_opts")
        val fromRaw = ro?.let { obj ->
            obj.optString("spider-x", "").takeIf { it.isNotBlank() && it != "null" }
                ?: obj.optString("spider_x", "").takeIf { it.isNotBlank() && it != "null" }
                ?: obj.optString("spx", "").takeIf { it.isNotBlank() && it != "null" }
        }
        return fromRaw ?: existingNode?.realitySpiderX?.takeIf { it.isNotBlank() && it != "null" } ?: ""
    }

    private fun extractRealityPublicKey(existingNode: ProxyNodeItem?, existingRawObj: JSONObject?): String {
        if (!existingNode?.realityPublicKey.isNullOrBlank()) {
            return existingNode!!.realityPublicKey
        }
        val ro = existingRawObj?.optJSONObject("reality-opts")
            ?: existingRawObj?.optJSONObject("reality_opts")
            ?: return ""
        return ro.optString("public-key", "").takeIf { it.isNotBlank() && it != "null" }
            ?: ro.optString("public_key", "").takeIf { it.isNotBlank() && it != "null" }
            ?: ro.optString("pbk", "").takeIf { it.isNotBlank() && it != "null" }
            ?: ""
    }

    private fun extractRealityShortId(existingNode: ProxyNodeItem?, existingRawObj: JSONObject?): String {
        if (!existingNode?.realityShortId.isNullOrBlank()) {
            return existingNode!!.realityShortId
        }
        val ro = existingRawObj?.optJSONObject("reality-opts")
            ?: existingRawObj?.optJSONObject("reality_opts")
            ?: return ""
        return ro.optString("short-id", "").takeIf { it.isNotBlank() && it != "null" }
            ?: ro.optString("short_id", "").takeIf { it.isNotBlank() && it != "null" }
            ?: ro.optString("sid", "").takeIf { it.isNotBlank() && it != "null" }
            ?: ""
    }

    private fun extractTuicReduceRtt(existingNode: ProxyNodeItem?, existingRawObj: JSONObject?): Boolean {
        if (existingRawObj != null) {
            if (existingRawObj.has("reduce-rtt") && !existingRawObj.isNull("reduce-rtt")) {
                return existingRawObj.optBoolean("reduce-rtt", false)
            }
            if (existingRawObj.has("reduce_rtt") && !existingRawObj.isNull("reduce_rtt")) {
                return existingRawObj.optBoolean("reduce_rtt", false)
            }
            if (existingRawObj.has("zero-rtt-handshake") && !existingRawObj.isNull("zero-rtt-handshake")) {
                return existingRawObj.optBoolean("zero-rtt-handshake", false)
            }
        }
        return existingNode?.zeroRttHandshake ?: false
    }

    /**
     * Hydrates the initial editor draft for create (`existingNode == null`), edit (`cloneFromName == null`),
     * or clone-and-edit (`cloneFromName != null`) mode.
     */
    fun createInitialDraft(
        existingNode: ProxyNodeItem?,
        cloneFromName: String? = null,
        existingNodeNames: Collection<String> = emptyList(),
    ): NodeEditorDraft {
        val existingProto = normalizeProtocol(existingNode?.type)
        val existingRawObj = parseRawJson(existingNode)
        val isCloning = !cloneFromName.isNullOrBlank() && existingNode != null

        val selectedProto = existingProto?.takeIf { p -> SUPPORTED_PROTOCOLS.any { it.first == p } } ?: "vless"
        val initialName = when {
            isCloning -> suggestCloneNodeName(cloneFromName!!, existingNodeNames)
            existingNode != null -> existingNode.name
            else -> ""
        }

        val rawVlessEnc = existingNode?.encryption?.takeIf { it.isNotBlank() }
            ?: existingRawObj?.optString("encryption", "")?.takeIf { it.isNotBlank() && it != "null" }
            ?: ""
        val initialCipherOrEnc = when (existingProto) {
            "ss" -> existingNode?.cipher?.ifBlank { "aes-256-gcm" } ?: "aes-256-gcm"
            "vmess" -> existingNode?.cipher?.ifBlank { "auto" } ?: "auto"
            "vless" -> when {
                rawVlessEnc == REDACTED_SECRET -> ""
                rawVlessEnc.isBlank() -> "none"
                else -> rawVlessEnc
            }
            null -> "none"
            else -> "aes-256-gcm"
        }

        val realityOptsObj = existingRawObj?.optJSONObject("reality-opts")
            ?: existingRawObj?.optJSONObject("reality_opts")
        val initialRealityEnabled = existingNode?.realityEnabled == true || realityOptsObj != null
        val initialVlessFlow = existingNode?.flow?.takeIf { it.isNotBlank() }
            ?: existingRawObj?.optString("flow", "")?.takeIf { it.isNotBlank() && it != "null" }
            ?: ""

        val rawPbk = extractRealityPublicKey(existingNode, existingRawObj)
        val rawSid = extractRealityShortId(existingNode, existingRawObj)
        val rawSpx = extractRealitySpiderX(existingNode, existingRawObj)

        val wsOptsObj = existingRawObj?.optJSONObject("ws-opts")
            ?: existingRawObj?.optJSONObject("ws_opts")
        val requiresVlessTcp = selectedProto == "vless" && (initialRealityEnabled || initialVlessFlow.isNotBlank())
        val rawNet = existingRawObj?.optString("network", "")?.trim()
            ?.takeIf { it.isNotEmpty() && it != "null" }
            ?: existingRawObj?.optString("transport", "")?.trim()
                ?.takeIf { it.isNotEmpty() && it != "null" }
        val isWsTransport = !requiresVlessTcp && (
            existingNode?.network.equals("ws", ignoreCase = true) ||
                rawNet.equals("ws", ignoreCase = true) ||
                wsOptsObj != null
            )
        val initialTransportNet = if (isWsTransport) "ws" else "tcp"

        val hydratedWsPath = existingNode?.wsPath?.takeIf { it.isNotBlank() }
            ?: wsOptsObj?.optString("path", "")?.takeIf { it.isNotBlank() && it != "null" }
            ?: if (isWsTransport) "/" else "/ws"
        val hydratedWsHost = existingNode?.wsHost?.takeIf { it.isNotBlank() }
            ?: wsOptsObj?.optJSONObject("headers")?.let { hdrs ->
                hdrs.optString("Host", "").takeIf { it.isNotBlank() && it != "null" }
                    ?: hdrs.optString("host", "").takeIf { it.isNotBlank() && it != "null" }
            }
            ?: ""
        val hydratedMaxEarlyData = existingNode?.maxEarlyData?.takeIf { it > 0 }
            ?: wsOptsObj?.optInt("max-early-data", 0)?.takeIf { it > 0 }
            ?: 0

        val initialAlpn = existingRawObj?.optJSONArray("alpn")?.let { arr ->
            buildList {
                for (i in 0 until arr.length()) {
                    val item = arr.optString(i, "").trim()
                    if (item.isNotEmpty()) add(item)
                }
            }.joinToString(", ")
        } ?: ""

        val initialTls = when {
            initialRealityEnabled -> true
            existingRawObj?.has("tls") == true -> existingRawObj.optBoolean("tls", existingNode?.tls ?: true)
            existingNode != null -> existingNode.tls
            else -> selectedProto in setOf("vless", "trojan", "anytls", "naive", "hysteria2", "tuic")
        }

        val initialNaiveProto = existingRawObj?.optString("protocol", existingNode?.naiveProtocol ?: "https")
            ?.trim()?.lowercase(Locale.ROOT)?.ifEmpty { "https" }
            ?: "https"
        val initialNaivePadding = if (existingRawObj?.has("padding") == true && !existingRawObj.isNull("padding")) {
            existingRawObj.optBoolean("padding", true)
        } else {
            existingNode?.naivePadding ?: true
        }
        val initialNaiveUot = when {
            existingRawObj?.has("udp-over-tcp") == true && !existingRawObj.isNull("udp-over-tcp") -> existingRawObj.optBoolean("udp-over-tcp", false)
            existingRawObj?.has("uot") == true && !existingRawObj.isNull("uot") -> existingRawObj.optBoolean("uot", false)
            else -> existingNode?.naiveUdpOverTcp ?: false
        }
        val initialNaiveUotVer = when {
            existingRawObj?.has("udp-over-tcp-version") == true && !existingRawObj.isNull("udp-over-tcp-version") -> existingRawObj.optInt("udp-over-tcp-version", 1)
            existingRawObj?.has("uot-version") == true && !existingRawObj.isNull("uot-version") -> existingRawObj.optInt("uot-version", 1)
            else -> existingNode?.naiveUotVersion ?: 1
        }.let { if (it == 2) 2 else 1 }
        val initialNaiveConcurrency = existingRawObj?.optInt("insecure-concurrency", existingNode?.naiveConcurrency ?: 1)
            ?.coerceIn(1, 16) ?: 1
        val initialNaiveCongestion = existingRawObj?.optString("congestion-controller", existingNode?.congestionController ?: "bbr")
            ?.takeIf { it.isNotBlank() && it != "null" } ?: "bbr"

        val initialUdp = when {
            selectedProto == "naive" -> (existingRawObj?.optBoolean("udp", existingNode?.udp ?: false) ?: false) && initialNaiveUot
            existingRawObj?.has("udp") == true -> existingRawObj.optBoolean("udp", existingNode?.udp ?: (selectedProto != "http"))
            existingNode != null -> existingNode.udp
            else -> selectedProto != "http"
        }

        return NodeEditorDraft(
            selectedProto = selectedProto,
            name = initialName,
            server = existingNode?.server ?: "",
            portText = (existingNode?.port ?: 443).toString(),
            username = existingNode?.username ?: "",
            secret = "",
            tuicPassword = "",
            cipherOrEnc = initialCipherOrEnc,
            vlessFlow = initialVlessFlow,
            vlessReality = initialRealityEnabled,
            realityPublicKey = rawPbk.takeIf { it != REDACTED_SECRET } ?: "",
            realityShortId = rawSid.takeIf { it != REDACTED_SECRET } ?: "",
            realitySpiderX = rawSpx,
            clientFingerprint = existingNode?.clientFingerprint?.ifBlank { "chrome" } ?: "chrome",
            hy2Ports = existingNode?.ports ?: "",
            hy2ObfsEnabled = existingNode?.obfs?.equals("salamander", ignoreCase = true) == true,
            hy2ObfsPassword = "",
            hy2Up = existingRawObj?.optString("up", "")?.takeIf { it != "null" } ?: "",
            hy2Down = existingRawObj?.optString("down", "")?.takeIf { it != "null" } ?: "",
            tuicUdpRelayMode = existingNode?.udpRelayMode?.ifBlank { "native" } ?: "native",
            tuicCongestion = existingNode?.congestionController?.ifBlank { "bbr" } ?: "bbr",
            tuicZeroRtt = extractTuicReduceRtt(existingNode, existingRawObj),
            naiveProtocol = initialNaiveProto,
            naivePadding = initialNaivePadding,
            naiveUdpOverTcp = initialNaiveUot,
            naiveUotVersion = initialNaiveUotVer,
            naiveConcurrencyText = initialNaiveConcurrency.toString(),
            naiveCongestion = initialNaiveCongestion,
            transportNet = initialTransportNet,
            wsPath = hydratedWsPath,
            wsHost = hydratedWsHost,
            maxEarlyDataText = hydratedMaxEarlyData.toString(),
            sni = existingNode?.sni ?: "",
            alpnText = initialAlpn,
            tlsEnabled = initialTls,
            udpEnabled = initialUdp,
            skipCertVerify = existingNode?.skipCertVerify ?: false,
        )
    }

    /**
     * Resolves the new `cipherOrEnc` value when the user taps another protocol chip.
     * Ensures switching away from and back to a VLESS+Encryption node preserves `""` (not `"none"`),
     * while switching from another protocol to VLESS resets to `"none"`.
     */
    fun resolveCipherOnProtocolSwitch(
        targetProto: String,
        currentCipherOrEnc: String,
        existingNode: ProxyNodeItem?,
    ): String {
        val existingProto = normalizeProtocol(existingNode?.type)
        return when (targetProto) {
            "ss" -> if (currentCipherOrEnc.isBlank() || currentCipherOrEnc == "none" || currentCipherOrEnc == "auto") {
                "aes-256-gcm"
            } else {
                currentCipherOrEnc
            }
            "vmess" -> if (currentCipherOrEnc !in VMESS_ALLOWED_CIPHERS) {
                "auto"
            } else {
                currentCipherOrEnc
            }
            "vless" -> {
                val isForeignCipher = currentCipherOrEnc in SS_AND_VMESS_DEFAULT_CIPHERS ||
                    currentCipherOrEnc.startsWith("2022-")
                if (isForeignCipher || currentCipherOrEnc.isBlank()) {
                    if (existingProto == "vless" && hasRedactedVlessEncryption(existingNode)) {
                        ""
                    } else {
                        "none"
                    }
                } else {
                    currentCipherOrEnc
                }
            }
            else -> currentCipherOrEnc
        }
    }

    /**
     * Validates [draft] and builds the Clash-compatible proxy node JSON payload submitted to
     * `nativeUpsertNodeJson` (create / edit) or `nativeUpsertNodeFromCloneJson` (clone-and-edit).
     */
    fun validateAndBuildNodeJson(
        draft: NodeEditorDraft,
        existingNode: ProxyNodeItem?,
        cloneFromName: String? = null,
    ): NodeBuildResult {
        val existingProto = normalizeProtocol(existingNode?.type)
        val existingRawObj = parseRawJson(existingNode)
        val hasBaseSource = existingNode != null
        val isCloning = !cloneFromName.isNullOrBlank() && hasBaseSource
        val protoSwitched = hasBaseSource && draft.selectedProto != existingProto
        val canPreserveSourceSecrets = hasBaseSource && !protoSwitched

        val supportsWs =
            (draft.selectedProto == "vless" && !draft.vlessReality && draft.vlessFlow.isBlank()) ||
                draft.selectedProto == "vmess" ||
                draft.selectedProto == "trojan"
        val isAuthOptional = draft.selectedProto == "socks5" || draft.selectedProto == "http" || draft.selectedProto == "naive"

        val cleanName = draft.name.trim()
        val cleanHost = draft.server.trim()
        val port = draft.portText.trim().toIntOrNull() ?: 0
        val cleanSec = draft.secret.trim()

        if (cleanName.isEmpty() || cleanHost.isEmpty() || port !in 1..65535) {
            return NodeBuildResult.ValidationError("请填写合法的节点名称、服务器地址与端口 (1-65535)")
        }
        if (isCloning && cleanName == cloneFromName!!.trim()) {
            return NodeBuildResult.ValidationError("副本名称不能与原节点相同，请修改节点名称")
        }
        if ((!hasBaseSource || protoSwitched) && !isAuthOptional && cleanSec.isEmpty()) {
            val msg = if (protoSwitched) {
                "切换节点协议后必须重新填写密码或 UUID"
            } else {
                "新建该协议节点必须填写密码或 UUID"
            }
            return NodeBuildResult.ValidationError(msg)
        }
        if (draft.selectedProto == "vless" && draft.vlessReality) {
            if (draft.sni.trim().isEmpty()) {
                return NodeBuildResult.ValidationError("启用 VLESS REALITY 时必须填写伪装目标域名 (ServerName)")
            }
            val hadRedactedPbk = canPreserveSourceSecrets &&
                extractRealityPublicKey(existingNode, existingRawObj) == REDACTED_SECRET
            if (draft.realityPublicKey.trim().isEmpty() && !hadRedactedPbk) {
                return NodeBuildResult.ValidationError("启用 VLESS REALITY 时必须填写服务端公钥 (Public Key)")
            }
        }
        if (draft.selectedProto == "hysteria2" && draft.hy2ObfsEnabled) {
            val hadRedactedObfsPass = canPreserveSourceSecrets &&
                existingRawObj?.optString("obfs-password", "") == REDACTED_SECRET
            if (draft.hy2ObfsPassword.trim().isEmpty() && !hadRedactedObfsPass) {
                return NodeBuildResult.ValidationError("启用 Salamander 混淆时必须填写混淆密码")
            }
        }

        val parsedEarlyData = if (supportsWs && draft.transportNet == "ws") {
            val rawEarly = draft.maxEarlyDataText.trim().ifEmpty { "0" }.toIntOrNull()
            if (rawEarly == null || rawEarly !in 0..65535) {
                return NodeBuildResult.ValidationError("0-RTT Early Data 字节数需为 0 - 65535 之间的整数")
            }
            rawEarly
        } else {
            0
        }

        // When editing or cloning an existing node of the same protocol, clone its raw JSON object so
        // advanced fields (`flow`, AnyTLS session-pool intervals, HTTP `headers`, extra `ws-opts.headers`,
        // custom `early-data-header-name`, TUIC `heartbeat-interval`/`disable-sni`, VMess `global-padding`)
        // are preserved on save.
        val baseJson = if (canPreserveSourceSecrets && existingRawObj != null) {
            JSONObject(existingRawObj.toString())
        } else {
            JSONObject()
        }

        val json = baseJson.apply {
            put("type", draft.selectedProto)
            put("name", cleanName)
            put("server", cleanHost)
            put("port", port)
            when (draft.selectedProto) {
                "http" -> remove("udp")
                "naive" -> put("udp", draft.naiveUdpOverTcp)
                else -> put("udp", draft.udpEnabled)
            }

            val applyAlpn = {
                val parsedAlpn = draft.alpnText
                    .split(',')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                if (parsedAlpn.isNotEmpty()) {
                    put("alpn", JSONArray(parsedAlpn))
                } else {
                    remove("alpn")
                }
            }

            val applyWsOpts = {
                if (supportsWs && draft.transportNet == "ws") {
                    put("network", "ws")
                    remove("transport")
                    val prevWs = optJSONObject("ws-opts") ?: optJSONObject("ws_opts")
                    val wsObj = if (prevWs != null) JSONObject(prevWs.toString()) else JSONObject()
                    val cleanPath = draft.wsPath.trim().ifEmpty { "/" }
                    wsObj.put("path", if (cleanPath.startsWith("/")) cleanPath else "/$cleanPath")
                    val prevHeaders = wsObj.optJSONObject("headers")
                    val headersObj = if (prevHeaders != null) JSONObject(prevHeaders.toString()) else JSONObject()
                    if (draft.wsHost.trim().isNotEmpty()) {
                        headersObj.remove("host")
                        headersObj.put("Host", draft.wsHost.trim())
                    } else {
                        headersObj.remove("Host")
                        headersObj.remove("host")
                    }
                    if (headersObj.length() > 0) {
                        wsObj.put("headers", headersObj)
                    } else {
                        wsObj.remove("headers")
                    }
                    if (parsedEarlyData > 0) {
                        wsObj.put("max-early-data", parsedEarlyData)
                        if (wsObj.optString("early-data-header-name", "").isBlank()) {
                            wsObj.put("early-data-header-name", "Sec-WebSocket-Protocol")
                        }
                    } else {
                        wsObj.remove("max-early-data")
                        wsObj.remove("early-data-header-name")
                    }
                    put("ws-opts", wsObj)
                    remove("ws_opts")
                } else {
                    put("network", "tcp")
                    remove("transport")
                    remove("ws-opts")
                    remove("ws_opts")
                }
            }

            when (draft.selectedProto) {
                "ss" -> {
                    put("cipher", draft.cipherOrEnc.trim().ifEmpty { "aes-256-gcm" })
                    put("password", cleanSec.ifEmpty { REDACTED_SECRET })
                }
                "vless" -> {
                    put("uuid", cleanSec.ifEmpty { NIL_UUID })
                    if (draft.vlessFlow.trim().isNotEmpty()) {
                        put("flow", draft.vlessFlow.trim())
                    } else {
                        remove("flow")
                    }
                    if (draft.vlessReality) {
                        put("encryption", "none")
                        put("tls", true)
                        put("skip-cert-verify", false)
                        remove("alpn")
                        val pbkVal = draft.realityPublicKey.trim().ifEmpty { REDACTED_SECRET }
                        val prevReality = if (canPreserveSourceSecrets) {
                            existingRawObj?.optJSONObject("reality-opts")
                                ?: existingRawObj?.optJSONObject("reality_opts")
                        } else {
                            null
                        }
                        val prevSid = extractRealityShortId(existingNode, existingRawObj)
                        val realityObj = (if (prevReality != null) JSONObject(prevReality.toString()) else JSONObject()).apply {
                            remove("public_key")
                            remove("pbk")
                            remove("short_id")
                            remove("sid")
                            remove("spider_x")
                            remove("spx")
                            put("public-key", pbkVal)
                            val sidTrim = draft.realityShortId.trim()
                            if (sidTrim.isNotEmpty()) {
                                put("short-id", sidTrim)
                            } else if (canPreserveSourceSecrets && prevSid == REDACTED_SECRET) {
                                put("short-id", REDACTED_SECRET)
                            } else {
                                remove("short-id")
                            }
                            val spxTrim = draft.realitySpiderX.trim()
                            if (spxTrim.isNotEmpty()) {
                                put("spider-x", spxTrim)
                            } else {
                                remove("spider-x")
                            }
                        }
                        put("reality-opts", realityObj)
                        remove("reality_opts")
                        if (draft.clientFingerprint.trim().isNotEmpty()) {
                            put("client-fingerprint", draft.clientFingerprint.trim())
                        } else {
                            remove("client-fingerprint")
                        }
                        remove("client_fingerprint")
                        remove("fp")
                    } else {
                        remove("reality-opts")
                        remove("reality_opts")
                        val encTrim = draft.cipherOrEnc.trim()
                        val hadRedactedEnc = hasRedactedVlessEncryption(existingNode)
                        val finalEnc = if (canPreserveSourceSecrets && hadRedactedEnc && encTrim.isEmpty()) {
                            REDACTED_SECRET
                        } else {
                            encTrim.ifEmpty { "none" }
                        }
                        put("encryption", finalEnc)
                        put("tls", draft.tlsEnabled)
                        put("skip-cert-verify", draft.skipCertVerify)
                        applyAlpn()
                    }
                    if (draft.sni.trim().isNotEmpty()) {
                        put("servername", draft.sni.trim())
                        remove("sni")
                    } else {
                        remove("servername")
                        remove("sni")
                    }
                    applyWsOpts()
                }
                "vmess" -> {
                    put("uuid", cleanSec.ifEmpty { NIL_UUID })
                    put("alterId", 0)
                    remove("alter-id")
                    remove("aid")
                    put("cipher", draft.cipherOrEnc.trim().ifEmpty { "auto" })
                    put("tls", draft.tlsEnabled)
                    if (draft.sni.trim().isNotEmpty()) {
                        put("servername", draft.sni.trim())
                        remove("sni")
                    } else {
                        remove("servername")
                        remove("sni")
                    }
                    put("skip-cert-verify", draft.skipCertVerify)
                    applyAlpn()
                    applyWsOpts()
                }
                "trojan" -> {
                    put("password", cleanSec.ifEmpty { REDACTED_SECRET })
                    put("tls", draft.tlsEnabled)
                    if (draft.sni.trim().isNotEmpty()) {
                        put("sni", draft.sni.trim())
                        remove("servername")
                    } else {
                        remove("sni")
                        remove("servername")
                    }
                    put("skip-cert-verify", draft.skipCertVerify)
                    applyAlpn()
                    applyWsOpts()
                }
                "hysteria2" -> {
                    put("password", cleanSec.ifEmpty { REDACTED_SECRET })
                    remove("auth-str")
                    remove("auth_str")
                    remove("auth")
                    if (draft.hy2Ports.trim().isNotEmpty()) {
                        put("ports", draft.hy2Ports.trim())
                    } else {
                        remove("ports")
                    }
                    remove("mport")
                    if (draft.hy2ObfsEnabled) {
                        put("obfs", "salamander")
                        val obfsPass = draft.hy2ObfsPassword.trim().ifEmpty { REDACTED_SECRET }
                        put("obfs-password", obfsPass)
                    } else {
                        remove("obfs")
                        remove("obfs-password")
                    }
                    remove("obfs_password")
                    if (draft.hy2Up.trim().isNotEmpty()) {
                        put("up", draft.hy2Up.trim())
                    } else {
                        remove("up")
                    }
                    if (draft.hy2Down.trim().isNotEmpty()) {
                        put("down", draft.hy2Down.trim())
                    } else {
                        remove("down")
                    }
                    if (draft.sni.trim().isNotEmpty()) {
                        put("sni", draft.sni.trim())
                        remove("servername")
                    } else {
                        remove("sni")
                        remove("servername")
                    }
                    put("skip-cert-verify", draft.skipCertVerify)
                    applyAlpn()
                }
                "tuic" -> {
                    put("uuid", cleanSec.ifEmpty { NIL_UUID })
                    val cleanTuicPass = draft.tuicPassword.trim()
                    val hadRedactedTuicPass = canPreserveSourceSecrets &&
                        existingRawObj?.optString("password", "") == REDACTED_SECRET
                    if (cleanTuicPass.isNotEmpty()) {
                        put("password", cleanTuicPass)
                    } else if (hadRedactedTuicPass) {
                        put("password", REDACTED_SECRET)
                    } else {
                        put("password", "")
                    }
                    put("udp-relay-mode", draft.tuicUdpRelayMode.trim().ifEmpty { "native" })
                    remove("udp_relay_mode")
                    put("congestion-controller", draft.tuicCongestion.trim().ifEmpty { "bbr" })
                    remove("congestion_controller")
                    remove("congestion-control")
                    remove("congestion_control")
                    put("reduce-rtt", draft.tuicZeroRtt)
                    remove("zero-rtt-handshake")
                    remove("reduce_rtt")
                    if (draft.sni.trim().isNotEmpty()) {
                        put("sni", draft.sni.trim())
                        remove("servername")
                    } else {
                        remove("sni")
                        remove("servername")
                    }
                    put("skip-cert-verify", draft.skipCertVerify)
                    applyAlpn()
                }
                "anytls" -> {
                    put("password", cleanSec.ifEmpty { REDACTED_SECRET })
                    if (draft.sni.trim().isNotEmpty()) {
                        put("sni", draft.sni.trim())
                        remove("servername")
                    } else {
                        remove("sni")
                        remove("servername")
                    }
                    put("skip-cert-verify", draft.skipCertVerify)
                    applyAlpn()
                }
                "naive" -> {
                    val np = draft.naiveProtocol.trim().lowercase(Locale.ROOT).let {
                        when (it) {
                            "quic", "h3" -> "quic"
                            "http", "h1" -> "http"
                            else -> "https"
                        }
                    }
                    put("protocol", np)
                    if (draft.username.trim().isNotEmpty()) {
                        put("username", draft.username.trim())
                    } else {
                        remove("username")
                    }
                    val hadSavedPassword = existingRawObj?.optString("password", "")?.isNotEmpty() == true ||
                        (existingRawObj == null && draft.username.trim().isNotEmpty())
                    if (cleanSec.isNotEmpty()) {
                        put("password", cleanSec)
                    } else if (canPreserveSourceSecrets && hadSavedPassword) {
                        put("password", REDACTED_SECRET)
                    } else {
                        remove("password")
                    }
                    if (draft.sni.trim().isNotEmpty() && np != "http") {
                        put("sni", draft.sni.trim())
                        remove("servername")
                    } else if (np == "http" || draft.sni.trim().isEmpty()) {
                        remove("sni")
                        remove("servername")
                    }
                    put("skip-cert-verify", if (np == "http") false else draft.skipCertVerify)
                    put("padding", draft.naivePadding)
                    val conc = draft.naiveConcurrencyText.trim().toIntOrNull()?.coerceIn(1, 16) ?: 1
                    put("insecure-concurrency", conc)
                    remove("insecure_concurrency")
                    if (np == "quic") {
                        put("congestion-controller", draft.naiveCongestion.trim().ifEmpty { "bbr" })
                    } else {
                        remove("congestion-controller")
                    }
                    put("udp", draft.naiveUdpOverTcp)
                    put("udp-over-tcp", draft.naiveUdpOverTcp)
                    remove("uot")
                    put("udp-over-tcp-version", if (draft.naiveUotVersion == 2) 2 else 1)
                    remove("uot-version")
                    remove("tls")
                    if (np == "http") {
                        remove("alpn")
                    } else {
                        applyAlpn()
                    }
                }
                "socks5", "http" -> {
                    if (draft.username.trim().isNotEmpty()) {
                        put("username", draft.username.trim())
                    } else {
                        remove("username")
                    }
                    val hadSavedPassword = existingRawObj?.optString("password", "")?.isNotEmpty() == true ||
                        (existingRawObj == null && draft.username.trim().isNotEmpty())
                    if (cleanSec.isNotEmpty()) {
                        put("password", cleanSec)
                    } else if (canPreserveSourceSecrets && hadSavedPassword) {
                        put("password", REDACTED_SECRET)
                    } else {
                        remove("password")
                    }
                    put("tls", draft.tlsEnabled)
                    if (draft.sni.trim().isNotEmpty()) {
                        put("sni", draft.sni.trim())
                        remove("servername")
                    } else {
                        remove("sni")
                        remove("servername")
                    }
                    put("skip-cert-verify", draft.skipCertVerify)
                }
            }
        }
        return NodeBuildResult.Success(json)
    }
}
