package app.eddy.browser

import app.eddy.browser.privacy.DomainSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainSetTest {
    private fun set(vararg domains: String) = DomainSet.build(domains.toList())

    @Test fun findsEveryEntry() {
        val domains = set("ads.example.com", "doubleclick.net", "tracker.example.org")
        assertEquals(3, domains.size)
        for (domain in listOf("ads.example.com", "doubleclick.net", "tracker.example.org")) {
            assertTrue(domain, domains.contains(domain))
        }
    }

    @Test fun sortsAndDeduplicates() {
        // Sorting is what makes the binary search possible; duplicates would break the offset walk.
        val domains = set("b.example.com", "a.example.com", "b.example.com")
        assertEquals(listOf("a.example.com", "b.example.com"), domains.toList())
        assertEquals(2, domains.size)
    }

    @Test fun refusesEntriesOutOfOrder() {
        // The blob is searched byte-wise and a duplicate is only recognised next to its twin, so an entry
        // in the wrong place would not fail - it would silently stop matching everything behind it.
        val builder = DomainSet.Builder()
        builder.add("b.example.com")
        builder.add("c.example.com")
        assertThrows(IllegalArgumentException::class.java) { builder.add("a.example.com") }
        // A prefix sorts before the entry it is a prefix of, so it may not come after it either.
        assertThrows(IllegalArgumentException::class.java) { builder.add("c.example.co") }
    }

    @Test fun doesNotMatchLongerOrShorterHosts() {
        val domains = set("example.com")
        assertFalse(domains.contains("notexample.com"))
        assertFalse(domains.contains("example.com.evil.net"))
        assertFalse(domains.contains("example.co"))
        assertFalse(domains.contains("ample.com"))
    }

    @Test fun matchesASuffixOfARequestHost() {
        // What isBlocked needs: google-analytics.com must block www.google-analytics.com and
        // x.y.google-analytics.com, without building a substring per level.
        val domains = set("google-analytics.com")
        assertTrue(domains.contains("www.google-analytics.com", 4))
        assertTrue(domains.contains("x.y.google-analytics.com", 4))
        assertFalse(domains.contains("www.google-analytics.com", 0))
        // Past the end of the host: no crash, no match.
        assertFalse(domains.contains("www.google-analytics.com", 25))
    }

    @Test fun anEmptySetMatchesNothing() {
        assertFalse(DomainSet.Empty.contains("example.com"))
        assertEquals(0, DomainSet.Empty.size)
        assertEquals(emptyList<String>(), DomainSet.Empty.toList())
    }

    @Test fun prefixesDoNotConfuseTheSearch() {
        // Byte order vs. "shorter is smaller": "ad.example.com" and "ads.example.com" share a prefix.
        val domains = set("ad.example.com", "ads.example.com", "ads.example.co")
        assertTrue(domains.contains("ad.example.com"))
        assertTrue(domains.contains("ads.example.com"))
        assertTrue(domains.contains("ads.example.co"))
        assertFalse(domains.contains("ads.example.comm"))
    }

    @Test fun crossesBlockBoundaries() {
        // The offsets are gone: every sixteenth entry starts a block and carries its own bytes.
        val hosts = (1..100).map { "host$it.example.com" } + listOf("zzz.example.com", "aaa.example.com")
        val domains = DomainSet.build(hosts)
        assertEquals(hosts.size, domains.size)
        for (host in hosts) assertTrue(host, domains.contains(host))
        assertFalse(domains.contains("host0.example.com"))
        assertFalse(domains.contains("host101.example.com"))
        assertEquals(hosts.sorted().first(), domains.toList().first())
    }

    @Test fun mergesTwoSetsWithoutDuplicates() {
        // What a list update does: the segments of all enabled lists become one set.
        val a = set("ads.example.com", "doubleclick.net", "shared.example.org")
        val b = set("shared.example.org", "tracker.example.net")
        val merged = DomainSet.merge(listOf(a, b))
        assertEquals(4, merged.size)
        assertEquals(listOf("ads.example.com", "doubleclick.net", "shared.example.org", "tracker.example.net"), merged.toList())
        for (host in listOf("ads.example.com", "doubleclick.net", "shared.example.org", "tracker.example.net")) {
            assertTrue(host, merged.contains(host))
        }
        assertEquals(a.toList(), DomainSet.merge(listOf(a)).toList())
        assertEquals(0, DomainSet.merge(listOf(DomainSet.Empty)).size)
    }

    @Test fun reportsThePositionOfAHost() {
        // The element-hiding store needs the position, the request blocker only the yes/no answer.
        val domains = set("a.example.com", "b.example.com", "c.example.com")
        assertEquals(0, domains.indexOf("a.example.com"))
        assertEquals(2, domains.indexOf("c.example.com"))
        assertEquals(-1, domains.indexOf("d.example.com"))
    }

    @Test fun aDamagedEntryAnswersFalseInsteadOfThrowing() {
        // This runs inside shouldInterceptRequest: a byte in the wrong place must cost one lookup, not the app.
        val domains = set("a.example.com", "b.example.com")
        domains.data[0] = 250.toByte() // the entry claims a prefix longer than the buffer it is decoded into
        assertFalse(domains.contains("a.example.com"))
        assertFalse(domains.contains("b.example.com"))
        // The same blob is walked when sets are merged, where -1 has to end the walk instead of a throw.
        assertEquals(emptyList<String>(), domains.toList())
    }

    @Test fun aDamagedBlockIndexIsRefused() {
        // The offsets have to climb and stay inside the blob; a table that does not is not a cache hit.
        val data = ByteArray(8)
        assertThrows(IllegalArgumentException::class.java) { DomainSet.of(data, intArrayOf(4, 2), 32) }
        assertThrows(IllegalArgumentException::class.java) { DomainSet.of(data, intArrayOf(0, 8), 32) }
    }
}
