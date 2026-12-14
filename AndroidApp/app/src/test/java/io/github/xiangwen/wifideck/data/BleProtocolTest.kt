package io.github.xiangwen.wifideck.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BleProtocolTest {

    @Test
    fun framer_handlesLfAndCrLfFragmentsIncludingSplitCrLf() {
        val framer = BleLineFramer()

        val chunk1 = "{\"t\":\"st\",\"ch\":1}\n{\"t\":\"cfg\",\"ap\":1}\r".toByteArray(Charsets.UTF_8)
        val chunk2 = "\n\r\n   \n{\"t\":\"id\",\"ssid\":\"Test\"}\r\n".toByteArray(Charsets.UTF_8)

        val out1 = framer.feed(chunk1)
        assertEquals(listOf("{\"t\":\"st\",\"ch\":1}"), out1)

        val out2 = framer.feed(chunk2)
        assertEquals(
            listOf(
                "{\"t\":\"cfg\",\"ap\":1}",
                "{\"t\":\"id\",\"ssid\":\"Test\"}"
            ),
            out2
        )
    }

    @Test
    fun framer_reassemblesMultiByteUtf8ChineseAcrossNotifyChunksWithoutCorruption() {
        val framer = BleLineFramer()
        val expected = "{\"t\":\"ap\",\"i\":0,\"s\":\"中文测试WiFi📶\",\"b\":\"AA:BB:CC:DD:EE:FF\",\"c\":36,\"r\":-45}"
        val rawPacket = (expected + "\n").toByteArray(Charsets.UTF_8)

        // Split into 2-byte Notify slices so 3-byte CJK and 4-byte emoji UTF-8 sequences span packets
        val collected = mutableListOf<String>()
        var idx = 0
        while (idx < rawPacket.size) {
            val end = (idx + 2).coerceAtMost(rawPacket.size)
            collected.addAll(framer.feed(rawPacket.copyOfRange(idx, end)))
            idx = end
        }

        assertEquals(listOf(expected), collected)
        assertTrue(collected.single().none { it == '\uFFFD' })
    }

    @Test
    fun framer_preservesJsonEscapesSplitAcrossChunks() {
        val framer = BleLineFramer()
        val expected = "{\"t\":\"log\",\"m\":\"SSID=\\\"A\\\\B\\u001bC\\\"\"}"
        val bytes = (expected + "\r\n").toByteArray(Charsets.UTF_8)
        val mid = bytes.size / 2

        assertEquals(emptyList<String>(), framer.feed(bytes.copyOfRange(0, mid)))
        assertEquals(listOf(expected), framer.feed(bytes.copyOfRange(mid, bytes.size)))
    }

    @Test
    fun framer_acceptsExact4096ByteLineAndRecoversAfterOversizeDropWithAndWithoutLf() {
        val framer = BleLineFramer(maxLineBytes = 4096)
        val warnings = mutableListOf<String>()

        // Exact 4096B line is accepted
        val exactLine = "{\"v\":\"" + "a".repeat(4088) + "\"}"
        assertEquals(
            listOf(exactLine),
            framer.feed((exactLine + "\n").toByteArray(Charsets.UTF_8)) { warnings.add(it) }
        )
        assertTrue(warnings.isEmpty())

        // Case 1: >4096B across chunks without LF enters oversizeDrop, then recovers on next LF
        val part1 = "x".repeat(3000).toByteArray(Charsets.UTF_8)
        val part2 = "y".repeat(1500).toByteArray(Charsets.UTF_8)
        val tailAndNext = ("z".repeat(100) + "\n{\"t\":\"st\",\"ch\":6}\n").toByteArray(Charsets.UTF_8)

        assertEquals(emptyList<String>(), framer.feed(part1) { warnings.add(it) })
        assertEquals(emptyList<String>(), framer.feed(part2) { warnings.add(it) })
        assertEquals(1, warnings.size)

        val recovered1 = framer.feed(tailAndNext) { warnings.add(it) }
        assertEquals(listOf("{\"t\":\"st\",\"ch\":6}"), recovered1)

        // Case 2: Single chunk containing >4096B line terminated by LF drops only that line and keeps next
        val singleOversizeChunk = ("o".repeat(4097) + "\n{\"t\":\"st\",\"ch\":11}\n").toByteArray(Charsets.UTF_8)
        val recovered2 = framer.feed(singleOversizeChunk) { warnings.add(it) }
        assertEquals(listOf("{\"t\":\"st\",\"ch\":11}"), recovered2)
        assertEquals(2, warnings.size)
    }

    @Test
    fun partialAndEmptyLinesDoNotConsumeNextAck() {
        val framer = BleLineFramer(32)
        val ack = "{\"t\":\"stop_ack\"}"
        framer.feed("{\"t\":\"lo".toByteArray())
        assertEquals(listOf(ack), framer.feed(("\n\n" + "x".repeat(33) + "\n" + ack + "\n").toByteArray()))
        assertEquals(3L, framer.droppedFrames)
        framer.reset()
        assertEquals(0L, framer.droppedFrames)
    }

    @Test
    fun framer_resetClearsHalfFrameAndOversizeDropState() {
        val framer = BleLineFramer(maxLineBytes = 16)
        assertEquals(emptyList<String>(), framer.feed("012345678901234567".toByteArray(Charsets.UTF_8)))

        framer.reset()
        assertEquals(
            listOf("{\"t\":\"st\"}"),
            framer.feed("{\"t\":\"st\"}\n".toByteArray(Charsets.UTF_8))
        )
    }

    @Test
    fun commandCodec_computesEffectivePayloadLimitsAcrossMtuValues() {
        assertEquals(20, BleCommandCodec.maxCommandPayloadBytes(10))
        assertEquals(20, BleCommandCodec.maxCommandPayloadBytes(23))
        assertEquals(21, BleCommandCodec.maxCommandPayloadBytes(24))
        assertEquals(219, BleCommandCodec.maxCommandPayloadBytes(222))
        assertEquals(219, BleCommandCodec.maxCommandPayloadBytes(247))
        assertEquals(219, BleCommandCodec.maxCommandPayloadBytes(512))
    }

    @Test
    fun commandCodec_sanitizesCrLfInjectionAndDetectsUrgentStops() {
        val empty = BleCommandCodec.prepareCommand(" \r\n\t ", mtu = 23)
        assertEquals(BleCommandCodec.PreparedCommand.Empty, empty)

        val sanitized = BleCommandCodec.prepareCommand("  set led on\r\n ", mtu = 23)
        assertEquals(
            BleCommandCodec.PreparedCommand.Ready("set led on", urgent = false, wireBytesLength = 10),
            sanitized
        )

        val stop1 = BleCommandCodec.prepareCommand("STOP\r\n", mtu = 23)
        val stop2 = BleCommandCodec.prepareCommand("stop all", mtu = 23)
        val stop3 = BleCommandCodec.prepareCommand("Stop Deauther", mtu = 23)
        val stop4 = BleCommandCodec.prepareCommand("stop #42", mtu = 23)
        val stop5 = BleCommandCodec.prepareCommand("STOP ALL #7", mtu = 23)
        val nonStop1 = BleCommandCodec.prepareCommand("stop sniff", mtu = 23)
        val nonStop2 = BleCommandCodec.prepareCommand("pause deauth", mtu = 23)
        val nonStop3 = BleCommandCodec.prepareCommand("stop #0", mtu = 23)
        assertTrue(stop1 is BleCommandCodec.PreparedCommand.Ready && stop1.urgent)
        assertTrue(stop2 is BleCommandCodec.PreparedCommand.Ready && stop2.urgent)
        assertTrue(stop3 is BleCommandCodec.PreparedCommand.Ready && stop3.urgent)
        assertTrue(stop4 is BleCommandCodec.PreparedCommand.Ready && stop4.urgent)
        assertTrue(stop5 is BleCommandCodec.PreparedCommand.Ready && stop5.urgent)
        assertTrue(nonStop1 is BleCommandCodec.PreparedCommand.Ready && !nonStop1.urgent)
        assertTrue(nonStop2 is BleCommandCodec.PreparedCommand.Ready && !nonStop2.urgent)
        assertTrue(nonStop3 is BleCommandCodec.PreparedCommand.Ready && !nonStop3.urgent)
    }

    @Test
    fun commandCodec_enforces20ByteAnd219ByteUtf8Boundaries() {
        // At default MTU=23, limit is 20B
        val exactly20Ascii = "a".repeat(20)
        val twentyOneAscii = "a".repeat(21)
        assertTrue(BleCommandCodec.prepareCommand(exactly20Ascii, mtu = 23) is BleCommandCodec.PreparedCommand.Ready)
        val rejectedAt23 = BleCommandCodec.prepareCommand(twentyOneAscii, mtu = 23)
        assertTrue(rejectedAt23 is BleCommandCodec.PreparedCommand.Rejected)
        assertTrue((rejectedAt23 as BleCommandCodec.PreparedCommand.Rejected).reason.contains("20B"))

        // Multi-byte UTF-8 check at MTU=23: "set ap_ssid 中测" = 12 + 6 = 18B (OK); + "试" = 21B (Rejected)
        assertTrue(BleCommandCodec.prepareCommand("set ap_ssid 中测", mtu = 23) is BleCommandCodec.PreparedCommand.Ready)
        assertTrue(BleCommandCodec.prepareCommand("set ap_ssid 中测试", mtu = 23) is BleCommandCodec.PreparedCommand.Rejected)

        // At MTU=247 (or 512), upper limit is 219B
        val exactly219Ascii = "b".repeat(219)
        val twoTwentyAscii = "b".repeat(220)
        assertTrue(BleCommandCodec.prepareCommand(exactly219Ascii, mtu = 247) is BleCommandCodec.PreparedCommand.Ready)
        val rejectedAt247 = BleCommandCodec.prepareCommand(twoTwentyAscii, mtu = 247)
        assertTrue(rejectedAt247 is BleCommandCodec.PreparedCommand.Rejected)
        assertTrue((rejectedAt247 as BleCommandCodec.PreparedCommand.Rejected).reason.contains("219B"))

        // 73 Chinese characters = 219 UTF-8 bytes (Ready); + "x" = 220B (Rejected)
        val exactly219Utf8 = "中".repeat(73)
        val twoTwentyUtf8 = exactly219Utf8 + "x"
        assertTrue(BleCommandCodec.prepareCommand(exactly219Utf8, mtu = 512) is BleCommandCodec.PreparedCommand.Ready)
        assertTrue(BleCommandCodec.prepareCommand(twoTwentyUtf8, mtu = 512) is BleCommandCodec.PreparedCommand.Rejected)
    }

    @Test
    fun commandCodec_prepareTargetedBssidCommands_validatesDeduplicatesChunksAndSupportsAll() {
        val b1 = "aa:bb:cc:dd:ee:01"
        val b2 = "AA:BB:CC:DD:EE:02"

        // Invalid scanSeq, empty BSSID list, and malformed BSSID are rejected
        assertTrue(
            BleCommandCodec.prepareTargetedBssidCommands("start deauther", 0L, listOf(b1), false, 247)
                is BleCommandCodec.PreparedCommandBatch.Rejected
        )
        assertTrue(
            BleCommandCodec.prepareTargetedBssidCommands("start deauther", 3L, emptyList(), false, 247)
                is BleCommandCodec.PreparedCommandBatch.Rejected
        )
        assertTrue(
            BleCommandCodec.prepareTargetedBssidCommands("start deauther", 3L, listOf(b1, "ZZ:BB:CC:DD:EE:FF"), false, 247)
                is BleCommandCodec.PreparedCommandBatch.Rejected
        )

        // Fast path: fits in single atomic packet, normalizes uppercase and deduplicates
        val single = BleCommandCodec.prepareTargetedBssidCommands(
            "start deauther\r\n",
            scanSeq = 7L,
            bssids = listOf(b1, b2, "AA:BB:CC:DD:EE:01"),
            selectAll = false,
            mtu = 247
        )
        assertEquals(
            BleCommandCodec.PreparedCommandBatch.Ready(
                listOf("start deauther @7 AA:BB:CC:DD:EE:01,AA:BB:CC:DD:EE:02")
            ),
            single
        )

        // Explicit selectAll fast path and low-MTU fallback
        val allSingle = BleCommandCodec.prepareTargetedBssidCommands(
            "start deauther",
            scanSeq = 7L,
            bssids = listOf(b1, b2),
            selectAll = true,
            mtu = 247
        )
        assertEquals(
            BleCommandCodec.PreparedCommandBatch.Ready(listOf("start deauther @7 all")),
            allSingle
        )
        val allTightMtu = BleCommandCodec.prepareTargetedBssidCommands(
            "attack_time 30000",
            scanSeq = 7L,
            bssids = listOf(b1, b2),
            selectAll = true,
            mtu = 26 // maxBytes = 23 -> "attack_time 30000 @7 all" (24B) splits into set target + launch
        )
        assertEquals(
            BleCommandCodec.PreparedCommandBatch.Ready(listOf("set target @7 all", "attack_time 30000 @7")),
            allTightMtu
        )

        // Auto-chunking: 18 BSSIDs exceed 219B single packet -> set target @9 + set target +@9 + launch @9#18
        val manyBssids = (1..18).map { "AA:BB:CC:DD:EE:%02X".format(it) }
        val chunked = BleCommandCodec.prepareTargetedBssidCommands(
            "start deauther",
            scanSeq = 9L,
            bssids = manyBssids,
            selectAll = false,
            mtu = 247
        )
        assertTrue(chunked is BleCommandCodec.PreparedCommandBatch.Ready)
        val cmds = (chunked as BleCommandCodec.PreparedCommandBatch.Ready).commands
        assertTrue(cmds.size >= 3)
        assertTrue(cmds.first().startsWith("set target @9 "))
        assertTrue(cmds[1].startsWith("set target +@9 "))
        assertEquals("start deauther @9#18", cmds.last())
        assertTrue(cmds.all { it.toByteArray(Charsets.UTF_8).size <= BleCommandCodec.MAX_CMD_BYTES })

        val flattened = cmds.dropLast(1).flatMap { cmd ->
            cmd.substringAfter("@9 ").split(",")
        }
        assertEquals(manyBssids, flattened)

        // Default MTU=23 (20B max) cannot fit even 1 BSSID -> rejected cleanly
        val tinyMtu = BleCommandCodec.prepareTargetedBssidCommands(
            "start deauther",
            scanSeq = 9L,
            bssids = listOf(b2),
            selectAll = false,
            mtu = 23
        )
        assertTrue(tinyMtu is BleCommandCodec.PreparedCommandBatch.Rejected)
    }

    @Test
    fun framer_handlesEmptyChunkWhitespaceOnlyAndSingleByteEmojiSlices() {
        val framer = BleLineFramer()
        assertEquals(emptyList<String>(), framer.feed(ByteArray(0)))
        assertEquals(emptyList<String>(), framer.feed("   \r\n\t\r\n".toByteArray(Charsets.UTF_8)))

        val expected = "{\"t\":\"log\",\"m\":\"⚡📡🔑测试\"}"
        val wire = (expected + "\r\n").toByteArray(Charsets.UTF_8)
        val out = mutableListOf<String>()
        for (b in wire) {
            out.addAll(framer.feed(byteArrayOf(b)))
        }
        assertEquals(listOf(expected), out)
    }

    @Test
    fun commandCodec_prepareSingleApBssidCommand_andQueueCapValidation() {
        assertEquals(
            BleCommandCodec.PreparedCommandBatch.Empty,
            BleCommandCodec.prepareTargetedBssidCommands("  \r\n ", 1L, listOf("AA:BB:CC:DD:EE:01"), false, mtu = 247)
        )

        assertTrue(
            BleCommandCodec.prepareSingleApBssidCommand(0L, "AA:BB:CC:DD:EE:01", mtu = 247)
                is BleCommandCodec.PreparedCommand.Rejected
        )
        assertTrue(
            BleCommandCodec.prepareSingleApBssidCommand(4L, "bad-bssid", mtu = 247)
                is BleCommandCodec.PreparedCommand.Rejected
        )
        val singleReady = BleCommandCodec.prepareSingleApBssidCommand(4L, "aa:bb:cc:dd:ee:ff", mtu = 247)
        assertEquals(
            BleCommandCodec.PreparedCommand.Ready(
                command = "single_ap @4 AA:BB:CC:DD:EE:FF",
                urgent = false,
                wireBytesLength = 30
            ),
            singleReady
        )

        // Exceeding MAX_CMD_QUEUE_SIZE chunks is rejected cleanly
        val hugeBssids = (0..400).map { "AA:BB:CC:DD:%02X:%02X".format((it shr 8) and 0xFF, it and 0xFF) }
        val rejected = BleCommandCodec.prepareTargetedBssidCommands("start deauther", 12L, hugeBssids, false, mtu = 512)
        assertTrue(rejected is BleCommandCodec.PreparedCommandBatch.Rejected)
        assertTrue((rejected as BleCommandCodec.PreparedCommandBatch.Rejected).reason.contains("${WriteAckTracker.MAX_CMD_QUEUE_SIZE}"))
    }

    @Test
    fun commandCodec_redactsCredentialCommandsForDiagnostics() {
        val sentinel = "SYNTH_CRED_CODEC_9Z1B"
        assertEquals("set ap_pass", BleCommandCodec.redactForDiagnostics("set ap_pass $sentinel"))
        assertEquals("set ap_pass", BleCommandCodec.redactForDiagnostics("  SET   ap_pass   $sentinel extra\r\n"))
        assertEquals("set admin_pass#2", BleCommandCodec.redactForDiagnostics("set admin_pass#2 $sentinel#123"))
        assertEquals("set admin_pass", BleCommandCodec.redactForDiagnostics("set admin_pass $sentinel"))
        assertEquals("admin_pass", BleCommandCodec.redactForDiagnostics("admin_pass $sentinel"))
        assertEquals("set_ap_pass", BleCommandCodec.redactForDiagnostics("set_ap_pass $sentinel"))
        assertEquals("set_admin_pass", BleCommandCodec.redactForDiagnostics("set_admin_pass $sentinel"))
        assertEquals("auth", BleCommandCodec.redactForDiagnostics("auth $sentinel"))
        assertEquals("token", BleCommandCodec.redactForDiagnostics("token $sentinel"))
        assertEquals("stop", BleCommandCodec.redactForDiagnostics("stop"))
        assertEquals("set led on", BleCommandCodec.redactForDiagnostics("set led on"))
        assertEquals("set ap_ssid LabDeck", BleCommandCodec.redactForDiagnostics("set ap_ssid LabDeck"))
    }
}
