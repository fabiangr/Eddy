package app.eddy.browser

import app.eddy.browser.privacy.CompiledRules
import app.eddy.browser.privacy.CosmeticIndex
import app.eddy.browser.privacy.CosmeticRule
import app.eddy.browser.privacy.DomainSet
import app.eddy.browser.privacy.NetworkRules
import app.eddy.browser.privacy.RuleSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CompiledRulesTest {
    private fun tempFile() = File.createTempFile("compiled", ".bin").apply { deleteOnExit() }

    private fun write(file: File, stamp: Long = 7L) = CompiledRules.write(
        file, stamp,
        RuleSet(
            listIds = listOf("easylist", "easyprivacy"),
            ads = DomainSet.build(listOf("ads.example.com", "doubleclick.net")),
            trackers = DomainSet.build(listOf("tracker.example.org")),
            adRules = NetworkRules.fromLines(listOf("||ads.example.com/x.js")),
            trackerRules = NetworkRules.fromLines(listOf("||track.example.org^")),
            cosmetic = CosmeticIndex.build(
                listOf(
                    CosmeticRule(listOf("example.com", "www.example.com"), ".ad-slot", false),
                    CosmeticRule(listOf("example.org"), "#banner", false),
                    CosmeticRule(listOf("example.com"), ".kept", true),
                ),
            ),
        ),
    )

    @Test fun readsBackWhatWasWritten() {
        val file = tempFile()
        write(file)
        val snapshot = CompiledRules.read(file, 7L, listOf("easylist", "easyprivacy"))
        assertNotNull(snapshot)
        snapshot!!
        assertEquals(listOf("easylist", "easyprivacy"), snapshot.listIds)
        assertEquals(listOf("ads.example.com", "doubleclick.net"), snapshot.ads.toList())
        assertEquals(listOf("tracker.example.org"), snapshot.trackers.toList())
        assertEquals(1, snapshot.adRules.size)
        assertTrue(snapshot.adRules.decision("https://ads.example.com/x.js", "ads.example.com", "example.com", true)!!)
        // No rule applies is null, not false: only an exception that matched allows a request.
        assertNull(snapshot.adRules.decision("https://track.example.org/x.js", "track.example.org", "example.com", true))
        assertTrue(snapshot.trackerRules.decision("https://track.example.org/x.js", "track.example.org", "example.com", true)!!)
        // Three entries: ".ad-slot" is written for example.com and www.example.com, "#banner" for a third
        // domain. Exceptions are not selectors that hide anything, so the count a log line prints leaves
        // ".kept" out.
        assertEquals(3, snapshot.cosmetic.size)
        assertEquals(".ad-slot{display:none!important}", snapshot.cosmetic.css("example.com"))
        assertEquals(".ad-slot{display:none!important}", snapshot.cosmetic.css("www.example.com"))
        // The un-hiding form flips, so a lost flag would hide what the list un-hides.
        assertTrue(snapshot.cosmetic.entries("example.com")!!.any { it.selector == ".kept" && it.exception })
        // Rules without a domain never get here; ":has()" rules go to their own style node.
        assertEquals(1, snapshot.cosmetic.entries("example.com")!!.count { it.selector == ".ad-slot" })
        assertNull(snapshot.cosmetic.cssHas("example.com"))
    }

    @Test fun aSegmentSurvivesAnotherBuild() {
        val file = tempFile()
        write(file, stamp = 7L)
        assertEquals(listOf("easylist", "easyprivacy"), CompiledRules.readSegment(file)!!.listIds)
        assertNull(CompiledRules.read(file, 8L, listOf("easylist", "easyprivacy")))
    }

    @Test fun anotherBuildIsIgnored() {
        val file = tempFile()
        write(file, stamp = 7L)
        assertNull(CompiledRules.read(file, 8L, listOf("easylist", "easyprivacy")))
    }

    @Test fun anotherSetOfListsIsIgnored() {
        val file = tempFile()
        write(file)
        assertNotNull(CompiledRules.read(file, 7L, listOf("easylist", "easyprivacy")))
        // Turning a list off or on leaves a merged file that no longer describes the rule set: it would
        // keep blocking for a list the user switched off, and stay silent for one switched on again.
        assertNull(CompiledRules.read(file, 7L, listOf("easylist")))
        assertNull(CompiledRules.read(file, 7L, listOf("easylist", "easyprivacy", "easylist-de")))
    }

    @Test fun countsRulesOfEveryKind() {
        // A download used to call a list empty when it had no domains, which threw away the lists that
        // carry nothing but URL or element-hiding rules.
        val urls = tempFile()
        CompiledRules.write(urls, 7L, RuleSet(listOf("urls"), DomainSet.Empty, DomainSet.Empty,
            NetworkRules.fromLines(listOf("||ads.example.com/x.js")), NetworkRules.Empty, CosmeticIndex.Empty))
        assertEquals(1, CompiledRules.read(urls, 7L, listOf("urls"))!!.ruleCount)
        val hidden = tempFile()
        CompiledRules.write(hidden, 7L, RuleSet(listOf("hide"), DomainSet.Empty, DomainSet.Empty,
            NetworkRules.Empty, NetworkRules.Empty,
            CosmeticIndex.build(listOf(CosmeticRule(listOf("example.com"), ".ad", false)))))
        assertEquals(1, CompiledRules.read(hidden, 7L, listOf("hide"))!!.ruleCount)
    }

    @Test fun keepsTheUrlRulesAsRules() {
        // The file stores what the parser made of the line, so a later start does not run the parser over
        // the list text again. Every field has to survive that: same rule, same decision.
        val lines = listOf(
            "||ads.example.com^",
            "@@||ads.example.com/player.js",
            "/pagead/*\$script",
            "||track.example.org^\$third-party,domain=news.example|~paid.news.example",
            "/AdServe/*\$match-case,1p",
        )
        val file = tempFile()
        CompiledRules.write(file, 7L, RuleSet(listOf("urls"), DomainSet.Empty, DomainSet.Empty,
            NetworkRules.fromLines(lines), NetworkRules.Empty, CosmeticIndex.Empty))
        val read = CompiledRules.read(file, 7L, listOf("urls"))!!
        assertEquals(5, read.adRules.size)
        val written = NetworkRules.fromLines(lines)
        // url, page host, third party, request type
        val probes = listOf(
            listOf("https://ads.example.com/x.js", "example.com", "true", "0"),
            listOf("https://ads.example.com/player.js", "example.com", "true", "0"),
            listOf("https://news.example/pagead/banner.js", "news.example", "true", "1"),
            listOf("https://news.example/pagead/banner.png", "news.example", "true", "2"),
            listOf("https://ads.example.com/x.js", "ads.example.com", "false", "0"),
            listOf("https://track.example.org/x.js", "news.example", "true", "0"),
            listOf("https://track.example.org/x.js", "paid.news.example", "true", "0"),
            listOf("https://cdn.example/adserve/x", "example.com", "true", "0"),
        )
        for ((url, page, third, type) in probes) {
            val host = url.substringAfter("://").substringBefore('/')
            assertEquals(
                "same decision for \$url on \$page",
                written.decision(url, host, page, third == "true", type.toInt()),
                read.adRules.decision(url, host, page, third == "true", type.toInt()),
            )
        }
    }

    @Test fun aTruncatedFileIsIgnored() {
        val file = tempFile()
        write(file)
        val cut = (file.length() / 2).toInt()
        file.writeBytes(file.readBytes().copyOf(cut))
        assertNull(CompiledRules.read(file, 7L, listOf("easylist", "easyprivacy")))
    }

    @Test fun aMissingFileIsIgnored() {
        assertNull(CompiledRules.read(File(tempFile().parentFile, "does-not-exist.bin"), 7L, listOf("easylist")))
    }

    @Test fun anotherVersionIsIgnored() {
        val file = tempFile()
        write(file)
        val bytes = file.readBytes()
        bytes[3] = (bytes[3].toInt() + 1).toByte()
        file.writeBytes(bytes)
        assertNull(CompiledRules.read(file, 7L, listOf("easylist", "easyprivacy")))
    }

    @Test fun aPayloadCutByOneByteIsIgnored() {
        val file = tempFile()
        write(file)
        val bytes = file.readBytes()
        file.writeBytes(bytes.copyOf(bytes.size - 1))
        assertNull(CompiledRules.read(file, 7L, listOf("easylist", "easyprivacy")))
    }

    @Test fun aLengthBeyondTheFileIsRefusedBeforeItAllocates() {
        // The length fields come out of the file: a corrupt one used to size an array of up to 64 MB before
        // the read noticed the file had ended. What is left of the file is the real bound, and asking for it
        // is one call.
        val file = tempFile()
        write(file)
        val bytes = file.readBytes()
        // 4 bytes version, 8 bytes stamp, 4 bytes list count: the first list id's length starts at 16.
        val huge = 1 shl 26
        bytes[16] = (huge ushr 24).toByte()
        bytes[17] = (huge ushr 16).toByte()
        bytes[18] = (huge ushr 8).toByte()
        bytes[19] = huge.toByte()
        file.writeBytes(bytes)
        assertNull(CompiledRules.read(file, 7L, listOf("easylist", "easyprivacy")))
    }

    @Test fun aCompleteFileIsReadableAndATruncatedOneIsNot() {
        // What the download asks before it sends an ETag: a segment it cannot parse has to be fetched again,
        // or the list answers 304 for ever. Two reads, not a full parse of the file.
        val file = tempFile()
        write(file)
        assertTrue(CompiledRules.isReadable(file))
        val bytes = file.readBytes()
        // The end marker is what a write that was killed never gets to write.
        file.writeBytes(bytes.copyOf(bytes.size - 8))
        assertFalse(CompiledRules.isReadable(file))
    }

    @Test fun aSegmentOfAnotherVersionIsNotReadable() {
        val file = tempFile()
        write(file)
        val bytes = file.readBytes()
        bytes[3] = (bytes[3].toInt() + 1).toByte()
        file.writeBytes(bytes)
        assertFalse(CompiledRules.isReadable(file))
    }
}
