package io.github.rustclashlabs.rustclash

import io.github.rustclashlabs.rustclash.ui.model.NodeEditorSupport
import io.github.rustclashlabs.rustclash.ui.model.ProxyNodeItem
import io.github.rustclashlabs.rustclash.ui.model.UiJsonParsers
import io.github.rustclashlabs.rustclash.vpn.NodeImportSupport
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NodeEditorAndExportTest {

    @Test
    fun vlessEncryptionRedactedIsPreservedOnEditAndCloneAndClearedOnlyWhenExplicitNone() {
        val rawRedacted = JSONObject(
            """
            {
              "name": "po0-sh-nube-sg-lg",
              "type": "vless",
              "server": "entry-old.example.com",
              "port": 443,
              "uuid": "00000000-0000-0000-0000-000000000000",
              "encryption": "***REDACTED***",
              "tls": false,
              "network": "tcp",
              "udp": true
            }
            """.trimIndent(),
        )
        val snapshot = UiJsonParsers.parseNodeManagerSnapshot(
            JSONObject()
                .put("ok", true)
                .put("nodes", org.json.JSONArray().put(rawRedacted))
                .toString(),
        )
        assertTrue(snapshot.ok)
        val existing = snapshot.nodes.single()
        assertEquals(NodeEditorSupport.REDACTED_SECRET, existing.encryption)

        // 1. Edit mode: cipherOrEnc MUST initialize to "" (NOT "none")
        val editDraft = NodeEditorSupport.createInitialDraft(existingNode = existing)
        assertEquals("", editDraft.cipherOrEnc)
        assertEquals("po0-sh-nube-sg-lg", editDraft.name)

        // Modifying only server & port preserves "***REDACTED***" so Rust restores real PQ key
        val editedEntry = NodeEditorSupport.validateAndBuildNodeJson(
            draft = editDraft.copy(
                name = "hs-gz-sg-lg",
                server = "relay-new.example.com",
                portText = "20443",
            ),
            existingNode = existing,
        )
        assertTrue(editedEntry is NodeEditorSupport.NodeBuildResult.Success)
        val editedJson = (editedEntry as NodeEditorSupport.NodeBuildResult.Success).json
        assertEquals("hs-gz-sg-lg", editedJson.getString("name"))
        assertEquals("relay-new.example.com", editedJson.getString("server"))
        assertEquals(20443, editedJson.getInt("port"))
        assertEquals(NodeEditorSupport.REDACTED_SECRET, editedJson.getString("encryption"))
        assertEquals(NodeEditorSupport.NIL_UUID, editedJson.getString("uuid"))

        // 2. Explicitly typing "none" disables encryption
        val clearedRes = NodeEditorSupport.validateAndBuildNodeJson(
            draft = editDraft.copy(cipherOrEnc = "none"),
            existingNode = existing,
        )
        assertTrue(clearedRes is NodeEditorSupport.NodeBuildResult.Success)
        assertEquals("none", (clearedRes as NodeEditorSupport.NodeBuildResult.Success).json.getString("encryption"))

        // 3. Entering a new PQ key replaces it with the trimmed value
        val customPq = "mlkem768x25519plus.native.0rtt.NEW_PQ_KEY_VALUE"
        val replacedRes = NodeEditorSupport.validateAndBuildNodeJson(
            draft = editDraft.copy(cipherOrEnc = "  $customPq  "),
            existingNode = existing,
        )
        assertTrue(replacedRes is NodeEditorSupport.NodeBuildResult.Success)
        assertEquals(customPq, (replacedRes as NodeEditorSupport.NodeBuildResult.Success).json.getString("encryption"))

        // 4. Switching protocol chip VLESS -> SS -> VLESS retains "" (not "none") so PQ key is still preserved
        val switchedToSs = NodeEditorSupport.resolveCipherOnProtocolSwitch("ss", editDraft.cipherOrEnc, existing)
        assertEquals("aes-256-gcm", switchedToSs)
        val switchedBackVless = NodeEditorSupport.resolveCipherOnProtocolSwitch("vless", switchedToSs, existing)
        assertEquals("", switchedBackVless)

        // 5. Clone mode: suggests non-colliding copy name and preserves redacted PQ encryption
        val cloneDraft = NodeEditorSupport.createInitialDraft(
            existingNode = existing,
            cloneFromName = existing.name,
            existingNodeNames = listOf("po0-sh-nube-sg-lg", "po0-sh-nube-sg-lg-copy"),
        )
        assertEquals("po0-sh-nube-sg-lg-copy-2", cloneDraft.name)
        assertEquals("", cloneDraft.cipherOrEnc)

        val cloneSameNameErr = NodeEditorSupport.validateAndBuildNodeJson(
            draft = cloneDraft.copy(name = existing.name),
            existingNode = existing,
            cloneFromName = existing.name,
        )
        assertTrue(cloneSameNameErr is NodeEditorSupport.NodeBuildResult.ValidationError)

        val cloneSaved = NodeEditorSupport.validateAndBuildNodeJson(
            draft = cloneDraft.copy(server = "relay-2.example.com", portText = "8443"),
            existingNode = existing,
            cloneFromName = existing.name,
        )
        assertTrue(cloneSaved is NodeEditorSupport.NodeBuildResult.Success)
        val cloneJson = (cloneSaved as NodeEditorSupport.NodeBuildResult.Success).json
        assertEquals("po0-sh-nube-sg-lg-copy-2", cloneJson.getString("name"))
        assertEquals("relay-2.example.com", cloneJson.getString("server"))
        assertEquals(8443, cloneJson.getInt("port"))
        assertEquals(NodeEditorSupport.REDACTED_SECRET, cloneJson.getString("encryption"))
        assertEquals(NodeEditorSupport.NIL_UUID, cloneJson.getString("uuid"))

        // 6. Brand-new VLESS node with blank cipherOrEnc defaults to "none" (never "***REDACTED***")
        val createDraft = NodeEditorSupport.createInitialDraft(existingNode = null)
        val createRes = NodeEditorSupport.validateAndBuildNodeJson(
            draft = createDraft.copy(
                selectedProto = "vless",
                name = "new-vless",
                server = "new.example.com",
                portText = "443",
                secret = "11111111-2222-3333-4444-555555555555",
                cipherOrEnc = "",
            ),
            existingNode = null,
        )
        assertTrue(createRes is NodeEditorSupport.NodeBuildResult.Success)
        assertEquals("none", (createRes as NodeEditorSupport.NodeBuildResult.Success).json.getString("encryption"))

        // 7. Switching an SS node to VLESS must never emit "***REDACTED***" for encryption
        val existingSs = ProxyNodeItem(
            name = "ss-node",
            type = "ss",
            server = "ss.example.com",
            port = 8388,
            cipher = "aes-256-gcm",
            rawRedactedJson = """{"type":"ss","name":"ss-node","server":"ss.example.com","port":8388,"cipher":"aes-256-gcm","password":"***REDACTED***"}""",
        )
        val switchedFromSs = NodeEditorSupport.resolveCipherOnProtocolSwitch("vless", "aes-256-gcm", existingSs)
        assertEquals("none", switchedFromSs)
        val ssToVlessRes = NodeEditorSupport.validateAndBuildNodeJson(
            draft = NodeEditorSupport.createInitialDraft(existingSs).copy(
                selectedProto = "vless",
                secret = "11111111-2222-3333-4444-555555555555",
                cipherOrEnc = "",
            ),
            existingNode = existingSs,
        )
        assertTrue(ssToVlessRes is NodeEditorSupport.NodeBuildResult.Success)
        assertEquals("none", (ssToVlessRes as NodeEditorSupport.NodeBuildResult.Success).json.getString("encryption"))
    }

    @Test
    fun vlessRealitySpiderXIsHydratedPreservedAndEditableOnEditAndClone() {
        val rawReality = JSONObject(
            """
            {
              "name": "jp-reality",
              "type": "vless",
              "server": "jp.example.com",
              "port": 443,
              "uuid": "00000000-0000-0000-0000-000000000000",
              "encryption": "none",
              "flow": "xtls-rprx-vision",
              "tls": true,
              "servername": "www.microsoft.com",
              "client-fingerprint": "chrome",
              "reality-opts": {
                "public-key": "***REDACTED***",
                "short-id": "***REDACTED***",
                "spider-x": "/search"
              },
              "udp": true
            }
            """.trimIndent(),
        )
        val parsed = UiJsonParsers.parseNodeManagerSnapshot(
            JSONObject()
                .put("ok", true)
                .put("nodes", org.json.JSONArray().put(rawReality))
                .toString(),
        )
        val node = parsed.nodes.single()
        assertTrue(node.realityEnabled)
        assertEquals("/search", node.realitySpiderX)

        // Edit without touching spider-x preserves spider-x, pbk, and sid
        val draft = NodeEditorSupport.createInitialDraft(node)
        assertEquals("/search", draft.realitySpiderX)
        val edited = NodeEditorSupport.validateAndBuildNodeJson(
            draft = draft.copy(server = "jp-relay.example.com"),
            existingNode = node,
        )
        assertTrue(edited is NodeEditorSupport.NodeBuildResult.Success)
        val ro = (edited as NodeEditorSupport.NodeBuildResult.Success).json.getJSONObject("reality-opts")
        assertEquals("***REDACTED***", ro.getString("public-key"))
        assertEquals("***REDACTED***", ro.getString("short-id"))
        assertEquals("/search", ro.getString("spider-x"))
        assertFalse(ro.has("spx"))
        assertFalse(ro.has("spider_x"))

        // Clone mode updates spider-x cleanly
        val cloned = NodeEditorSupport.validateAndBuildNodeJson(
            draft = NodeEditorSupport.createInitialDraft(node, cloneFromName = node.name, existingNodeNames = listOf(node.name))
                .copy(realitySpiderX = "/custom-spx"),
            existingNode = node,
            cloneFromName = node.name,
        )
        assertTrue(cloned is NodeEditorSupport.NodeBuildResult.Success)
        val clonedRo = (cloned as NodeEditorSupport.NodeBuildResult.Success).json.getJSONObject("reality-opts")
        assertEquals("/custom-spx", clonedRo.getString("spider-x"))
        assertEquals("***REDACTED***", clonedRo.getString("public-key"))
    }

    @Test
    fun tuicReduceRttHydratesCorrectlyAndRemovesZeroRttAliasToPreventSerdeDuplicateField() {
        val rawTuic = JSONObject(
            """
            {
              "name": "sg-tuic",
              "type": "tuic",
              "server": "sg.example.com",
              "port": 8443,
              "uuid": "00000000-0000-0000-0000-000000000000",
              "password": "***REDACTED***",
              "udp-relay-mode": "native",
              "congestion-controller": "bbr",
              "reduce-rtt": true,
              "disable-sni": true,
              "heartbeat-interval": 15000,
              "sni": "sg.example.com",
              "udp": true
            }
            """.trimIndent(),
        )
        val parsed = UiJsonParsers.parseNodeManagerSnapshot(
            JSONObject()
                .put("ok", true)
                .put("nodes", org.json.JSONArray().put(rawTuic))
                .toString(),
        )
        val node = parsed.nodes.single()
        assertTrue("TUIC reduce-rtt: true must hydrate into zeroRttHandshake", node.zeroRttHandshake)

        // Legacy zero-rtt-handshake alias also hydrates properly
        val legacyTuic = JSONObject(rawTuic.toString()).apply {
            remove("reduce-rtt")
            put("zero-rtt-handshake", true)
        }
        val parsedLegacy = UiJsonParsers.parseNodeManagerSnapshot(
            JSONObject()
                .put("ok", true)
                .put("nodes", org.json.JSONArray().put(legacyTuic))
                .toString(),
        )
        assertTrue(parsedLegacy.nodes.single().zeroRttHandshake)

        // Saving edited TUIC node writes ONLY "reduce-rtt" and removes "zero-rtt-handshake"
        val draft = NodeEditorSupport.createInitialDraft(node)
        assertTrue(draft.tuicZeroRtt)
        val saved = NodeEditorSupport.validateAndBuildNodeJson(
            draft = draft.copy(server = "sg2.example.com"),
            existingNode = node,
        )
        assertTrue(saved is NodeEditorSupport.NodeBuildResult.Success)
        val savedJson = (saved as NodeEditorSupport.NodeBuildResult.Success).json
        assertTrue(savedJson.getBoolean("reduce-rtt"))
        assertFalse(savedJson.has("zero-rtt-handshake"))
        assertFalse(savedJson.has("reduce_rtt"))
        assertEquals("***REDACTED***", savedJson.getString("password"))
        assertTrue(savedJson.getBoolean("disable-sni"))
        assertEquals(15000, savedJson.getInt("heartbeat-interval"))

        // Saving from legacy raw JSON containing "zero-rtt-handshake" also strips duplicate alias
        val legacySaved = NodeEditorSupport.validateAndBuildNodeJson(
            draft = NodeEditorSupport.createInitialDraft(parsedLegacy.nodes.single()).copy(tuicZeroRtt = false),
            existingNode = parsedLegacy.nodes.single(),
        )
        assertTrue(legacySaved is NodeEditorSupport.NodeBuildResult.Success)
        val legacyJson = (legacySaved as NodeEditorSupport.NodeBuildResult.Success).json
        assertFalse(legacyJson.getBoolean("reduce-rtt"))
        assertFalse(legacyJson.has("zero-rtt-handshake"))
    }

    @Test
    fun wsOptsWithoutExplicitNetworkFieldIsDetectedAndPreservedOnEdit() {
        val rawWsNoNetwork = JSONObject(
            """
            {
              "name": "us-ws-node",
              "type": "vless",
              "server": "cdn.example.com",
              "port": 443,
              "uuid": "00000000-0000-0000-0000-000000000000",
              "encryption": "none",
              "tls": true,
              "servername": "ws.example.com",
              "ws-opts": {
                "path": "/ray",
                "headers": {
                  "Host": "ws.example.com",
                  "X-Custom": "keep-me"
                },
                "max-early-data": 2048,
                "early-data-header-name": "Sec-WebSocket-Protocol"
              },
              "udp": true
            }
            """.trimIndent(),
        )
        val parsed = UiJsonParsers.parseNodeManagerSnapshot(
            JSONObject()
                .put("ok", true)
                .put("nodes", org.json.JSONArray().put(rawWsNoNetwork))
                .toString(),
        )
        val node = parsed.nodes.single()
        assertEquals("ws", node.network)

        // Even if ProxyNodeItem.network was forced to "tcp", rawRedactedJson ws-opts still triggers WS detection
        val staleNetworkNode = node.copy(network = "tcp")
        val draft = NodeEditorSupport.createInitialDraft(staleNetworkNode)
        assertEquals("ws", draft.transportNet)
        assertEquals("/ray", draft.wsPath)
        assertEquals("ws.example.com", draft.wsHost)
        assertEquals("2048", draft.maxEarlyDataText)

        val saved = NodeEditorSupport.validateAndBuildNodeJson(
            draft = draft.copy(server = "cdn2.example.com"),
            existingNode = staleNetworkNode,
        )
        assertTrue(saved is NodeEditorSupport.NodeBuildResult.Success)
        val savedJson = (saved as NodeEditorSupport.NodeBuildResult.Success).json
        assertEquals("ws", savedJson.getString("network"))
        val wsOpts = savedJson.getJSONObject("ws-opts")
        assertEquals("/ray", wsOpts.getString("path"))
        assertEquals(2048, wsOpts.getInt("max-early-data"))
        assertEquals("ws.example.com", wsOpts.getJSONObject("headers").getString("Host"))
        assertEquals("keep-me", wsOpts.getJSONObject("headers").getString("X-Custom"))
    }

    @Test
    fun exportedNodeParserPreservesSensitiveCredentialsAndRedactsErrorsOnly() {
        val secretPq = "mlkem768x25519plus.native.0rtt." + "A".repeat(1600)
        val fullUri = "vless://11111111-2222-3333-4444-555555555555@sg.example.com:443?encryption=$secretPq&security=none&type=tcp#SG-PQ"
        val fullYaml = "proxies:\n  - name: SG-PQ\n    type: vless\n    encryption: $secretPq\n"
        val rawOk = JSONObject()
            .put("ok", true)
            .put("name", "SG-PQ")
            .put("protocol", "VLESS+Encryption")
            .put("uri", fullUri)
            .put("yaml", fullYaml)
            .put("redacted", false)
            .toString()

        val parsed = UiJsonParsers.parseExportedNodeResponse(rawOk)
        assertTrue(parsed.isSuccess)
        val exported = parsed.getOrThrow()
        assertEquals("SG-PQ", exported.name)
        assertEquals("VLESS+Encryption", exported.protocol)
        assertEquals(fullUri, exported.uri)
        assertEquals(fullYaml.trim(), exported.yaml)
        assertFalse(exported.redacted)

        val rawErr = JSONObject()
            .put("ok", false)
            .put("error", "failed for uuid=11111111-2222-3333-4444-555555555555")
            .toString()
        val parsedErr = UiJsonParsers.parseExportedNodeResponse(rawErr)
        assertTrue(parsedErr.isFailure)
        val errMsg = parsedErr.exceptionOrNull()?.message.orEmpty()
        assertFalse(errMsg.contains("11111111-2222-3333-4444-555555555555"))
        assertTrue(errMsg.contains("***REDACTED***"))
    }

    @Test
    fun qrCodeRoundTripsLong1800CharVlessPqEncryptionUri() {
        val pqBlob = buildString {
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            for (i in 0 until 1680) {
                append(alphabet[(i * 31 + 7) % alphabet.length])
            }
        }
        val longVlessPqUri =
            "vless://550e8400-e29b-41d4-a716-446655440000@sg-relay.example.com:443" +
                "?encryption=mlkem768x25519plus.native.0rtt.$pqBlob&security=none&type=tcp#po0-sh-nube-sg-lg"
        assertTrue("Expected URI length around ~1800 chars, got ${longVlessPqUri.length}", longVlessPqUri.length in 1750..1900)

        val (pixels, dim) = NodeImportSupport.encodeQrCodeToArgbPixels(longVlessPqUri, dimension = 600)
        assertTrue(dim >= 137)
        val decoded = NodeImportSupport.decodeQrCodeFromArgbPixels(pixels, dim, dim)
        assertEquals(longVlessPqUri, decoded)

        // Short URI (<= 600 bytes, ErrorCorrectionLevel.M) also round-trips cleanly
        val shortUri = "vless://550e8400-e29b-41d4-a716-446655440000@sg.example.com:443?encryption=none&security=tls#SG"
        val (shortPixels, shortDim) = NodeImportSupport.encodeQrCodeToArgbPixels(shortUri, dimension = 440)
        assertEquals(shortUri, NodeImportSupport.decodeQrCodeFromArgbPixels(shortPixels, shortDim, shortDim))

        // Payload exceeding QR v40 binary limit (> 2,953 UTF-8 bytes) throws cleanly so NodeExportDialog shows fallback
        val oversizedUri = "vless://550e8400-e29b-41d4-a716-446655440000@sg.example.com:443?encryption=" + "A".repeat(3100)
        val overflowResult = runCatching {
            NodeImportSupport.encodeQrCodeToArgbPixels(oversizedUri, dimension = 600)
        }
        assertTrue("Expected WriterException on >2953-byte QR payload", overflowResult.isFailure)
    }

    @Test
    fun wsOptsSnakeCaseAliasAndCloneNameCollisionsAreHandledCleanly() {
        assertEquals("HK-01-copy", NodeEditorSupport.suggestCloneNodeName("HK-01", listOf("HK-01")))
        assertEquals(
            "HK-01-copy-3",
            NodeEditorSupport.suggestCloneNodeName("HK-01", listOf("HK-01", "HK-01-copy", "HK-01-copy-2")),
        )
        assertEquals("node-copy", NodeEditorSupport.suggestCloneNodeName("   ", emptyList()))

        val rawSnakeWs = JSONObject(
            """
            {
              "name": "legacy-ws",
              "type": "trojan",
              "server": "cdn.example.com",
              "port": 443,
              "password": "***REDACTED***",
              "tls": true,
              "ws_opts": {
                "path": "/legacy",
                "headers": { "Host": "legacy.example.com" }
              }
            }
            """.trimIndent(),
        )
        val parsed = UiJsonParsers.parseNodeManagerSnapshot(
            JSONObject()
                .put("ok", true)
                .put("nodes", org.json.JSONArray().put(rawSnakeWs))
                .toString(),
        )
        val node = parsed.nodes.single()
        assertEquals("ws", node.network)
        val draft = NodeEditorSupport.createInitialDraft(node)
        assertEquals("ws", draft.transportNet)
        assertEquals("/legacy", draft.wsPath)
        assertEquals("legacy.example.com", draft.wsHost)

        val saved = NodeEditorSupport.validateAndBuildNodeJson(
            draft = draft.copy(server = "cdn2.example.com"),
            existingNode = node,
        )
        assertTrue(saved is NodeEditorSupport.NodeBuildResult.Success)
        val json = (saved as NodeEditorSupport.NodeBuildResult.Success).json
        assertEquals("ws", json.getString("network"))
        assertTrue(json.has("ws-opts"))
        assertFalse(json.has("ws_opts"))
        assertEquals("/legacy", json.getJSONObject("ws-opts").getString("path"))
    }

    @Test
    fun naiveProxyDeepLinkRedactionAndEditorPreservation() {
        val httpsUri = "naive+https://alice:super-secret-pass@edge.example.com:443?padding=true&uot=1#HK-Naive"
        val quicUri = "naive+quic://bob:quic-secret@edge.example.com:443?uot=1&uot-version=2#SG-Naive"
        assertEquals(
            httpsUri,
            NodeImportSupport.extractImportPayloadFromIntent(
                action = "android.intent.action.VIEW",
                mimeType = null,
                extraText = null,
                dataUriString = httpsUri,
            ),
        )
        assertEquals(
            quicUri,
            NodeImportSupport.extractImportPayloadFromIntent(
                action = "android.intent.action.VIEW",
                mimeType = null,
                extraText = null,
                dataUriString = quicUri,
            ),
        )

        val preview = NodeImportSupport.classifyExternalImportPreview("$httpsUri\n$quicUri")
        assertEquals(NodeImportSupport.ExternalImportKind.PROXY_SHARE_URIS, preview.kind)
        assertEquals(2, preview.proxyUriCount)
        assertTrue(preview.protocols.contains("NaiveProxy"))
        assertFalse(preview.sanitizedPayloadPreview.contains("super-secret-pass"))
        assertFalse(preview.sanitizedPayloadPreview.contains("quic-secret"))

        // Editor create (defaults to udp=false unless UoT enabled)
        val createDraft = NodeEditorSupport.createInitialDraft(existingNode = null)
        val created = NodeEditorSupport.validateAndBuildNodeJson(
            draft = createDraft.copy(
                selectedProto = "naive",
                name = "new-naive",
                server = "naive.example.com",
                portText = "443",
                username = "alice",
                secret = "pw123",
                naiveProtocol = "https",
                naivePadding = true,
                naiveUdpOverTcp = false,
            ),
            existingNode = null,
        )
        assertTrue(created is NodeEditorSupport.NodeBuildResult.Success)
        val createdJson = (created as NodeEditorSupport.NodeBuildResult.Success).json
        assertEquals("naive", createdJson.getString("type"))
        assertEquals("https", createdJson.getString("protocol"))
        assertEquals(false, createdJson.getBoolean("udp"))
        assertEquals(false, createdJson.getBoolean("udp-over-tcp"))
        assertEquals(true, createdJson.getBoolean("padding"))

        // Editor edit/clone preserves redacted password + ca + ech-opts + extra-headers + timeouts
        val rawRedacted = JSONObject(
            """
            {
              "name": "hk-naive",
              "type": "naive",
              "server": "edge.example.com",
              "port": 443,
              "protocol": "quic",
              "username": "alice",
              "password": "***REDACTED***",
              "sni": "edge.example.com",
              "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
              "ech-opts": { "enable": true, "query-server-name": "ech.example.com" },
              "extra-headers": { "X-Custom": "***REDACTED***" },
              "idle-timeout": 300,
              "tunnel-timeout": 600,
              "alpn": ["h3"],
              "padding": true,
              "insecure-concurrency": 2,
              "udp": true,
              "udp-over-tcp": true,
              "udp-over-tcp-version": 2
            }
            """.trimIndent(),
        )
        val parsed = UiJsonParsers.parseNodeManagerSnapshot(
            JSONObject()
                .put("ok", true)
                .put("nodes", org.json.JSONArray().put(rawRedacted))
                .toString(),
        )
        val existing = parsed.nodes.single()
        assertEquals("Naive·QUIC", existing.protocolShortBadge)
        assertEquals("quic", existing.naiveProtocol)
        assertEquals(2, existing.naiveUotVersion)
        assertEquals(2, existing.naiveConcurrency)
        assertTrue(existing.udp)

        val editDraft = NodeEditorSupport.createInitialDraft(existingNode = existing)
        assertEquals("quic", editDraft.naiveProtocol)
        assertTrue(editDraft.naiveUdpOverTcp)
        assertEquals(2, editDraft.naiveUotVersion)
        assertEquals("2", editDraft.naiveConcurrencyText)

        val edited = NodeEditorSupport.validateAndBuildNodeJson(
            draft = editDraft.copy(server = "edge2.example.com"),
            existingNode = existing,
        )
        assertTrue(edited is NodeEditorSupport.NodeBuildResult.Success)
        val editedJson = (edited as NodeEditorSupport.NodeBuildResult.Success).json
        assertEquals("edge2.example.com", editedJson.getString("server"))
        assertEquals(NodeEditorSupport.REDACTED_SECRET, editedJson.getString("password"))
        assertTrue(editedJson.getString("ca").contains("BEGIN CERTIFICATE"))
        assertTrue(editedJson.getJSONObject("ech-opts").getBoolean("enable"))
        assertEquals(
            NodeEditorSupport.REDACTED_SECRET,
            editedJson.getJSONObject("extra-headers").getString("X-Custom"),
        )
        assertEquals(300, editedJson.getInt("idle-timeout"))
        assertEquals(600, editedJson.getInt("tunnel-timeout"))
        assertEquals("h3", editedJson.getJSONArray("alpn").getString(0))
        assertEquals(2, editedJson.getInt("udp-over-tcp-version"))
        assertTrue(editedJson.getBoolean("udp"))
    }
}
