package app.eddy.browser

import app.eddy.browser.privacy.CompiledRules
import app.eddy.browser.privacy.CosmeticIndex
import app.eddy.browser.privacy.CosmeticRule
import app.eddy.browser.privacy.DomainSet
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
        listIds = listOf("easylist", "easyprivacy"),
        ads = DomainSet.build(listOf("ads.example.com", "doubleclick.net")),
        trackers = DomainSet.build(listOf("tracker.example.org")),
        adUrls = listOf("||ads.example.com/x.js"),
        trackerUrls = listOf("||track.example.org^"),
        cosmetic = CosmeticIndex.build(
            listOf(
                CosmeticRule(listOf("example.com", "www.example.com"), ".ad-slot", false),
                CosmeticRule(emptyList(), "#banner", false),
                CosmeticRule(listOf("example.com"), ".kept", true),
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
        assertEquals(listOf("||ads.example.com/x.js"), snapshot.adUrls)
        assertEquals(listOf("||track.example.org^"), snapshot.trackerUrls)
        // Two domains, three entries: ".ad-slot" is written for both of them. Exceptions are not
        // selectors that hide anything, so the count that a log line prints leaves ".kept" out.
        assertEquals(2, snapshot.cosmetic.size)
        assertEquals(".ad-slot{display:none!important}", snapshot.cosmetic.css("example.com"))
        assertEquals(".ad-slot{display:none!important}", snapshot.cosmetic.css("www.example.com"))
        // The un-hiding form flips, so a lost flag would hide what the list un-hides.
        assertTrue(snapshot.cosmetic.entries("example.com")!!.any { it.selector == ".kept" && it.exception })
        // Rules without a domain stay out; ":has()" rules go to their own style node.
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
        CompiledRules.write(urls, 7L, listOf("urls"), DomainSet.Empty, DomainSet.Empty,
            listOf("||ads.example.com/x.js"), emptyList(), CosmeticIndex.Empty)
        assertEquals(1, CompiledRules.read(urls, 7L, listOf("urls"))!!.ruleCount)
        val hidden = tempFile()
        CompiledRules.write(hidden, 7L, listOf("hide"), DomainSet.Empty, DomainSet.Empty,
            emptyList(), emptyList(),
            CosmeticIndex.build(listOf(CosmeticRule(listOf("example.com"), ".ad", false))))
        assertEquals(1, CompiledRules.read(hidden, 7L, listOf("hide"))!!.ruleCount)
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
}
