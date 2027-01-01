package app.eddy.browser

import app.eddy.browser.privacy.ContentBlocker
import app.eddy.browser.privacy.NetworkRule
import app.eddy.browser.privacy.NetworkRules
import app.eddy.browser.privacy.RulePayload
import org.junit.Assert.*
import org.junit.Test

class NetworkRulesTest {
    @Test fun blocksPathsWithoutBlockingWholeSite() {
        val rules = NetworkRules.fromLines(listOf("||example.com/ads/*"))
        assertEquals(true, rules.decision("https://cdn.example.com/ads/banner.js", "cdn.example.com", "example.com", false))
        assertNull(rules.decision("https://example.com/news", "example.com", "example.com", false))
        assertNull(rules.decision("https://notexample.com/ads/banner.js", "notexample.com", "example.com", true))
    }

    @Test fun exceptionsOverrideBlocks() {
        val rules = NetworkRules.fromLines(listOf("||example.com/ads/*", "@@||example.com/ads/player.js"))
        assertEquals(false, rules.decision("https://example.com/ads/player.js", "example.com", "news.com", true))
    }

    @Test fun respectsPageDomainsAndPartyRestrictions() {
        val rules = NetworkRules.fromLines(listOf("||ads.com^\$third-party,domain=news.com|~paid.news.com"))
        assertEquals(true, rules.decision("https://ads.com/banner", "ads.com", "www.news.com", true))
        assertNull(rules.decision("https://ads.com/banner", "ads.com", "paid.news.com", true))
        assertNull(rules.decision("https://ads.com/banner", "ads.com", "other.com", true))
        assertNull(rules.decision("https://ads.com/banner", "ads.com", "news.com", false))
    }

    @Test fun separatorDoesNotMatchLongerHost() {
        val rules = NetworkRules.fromLines(listOf("||ads.com^"))
        assertNull(rules.decision("https://ads.com.evil.org/banner", "ads.com.evil.org", "news.com", true))
        assertEquals(true, rules.decision("https://ads.com:443/banner", "ads.com", "news.com", true))
    }

    @Test fun genericPathsMatchFirstPartyResources() {
        val rules = NetworkRules.fromLines(listOf("/pagead/*"))
        assertEquals(true, rules.decision("https://news.com/pagead/banner.js", "news.com", "news.com", false))
        assertNull(rules.decision("https://news.com/story", "news.com", "news.com", false))
    }

    @Test fun unsupportedSyntaxIsIgnoredRatherThanBroadened() {
        assertNull(NetworkRule.parse("||ads.com^\$popup"))
        assertNull(NetworkRule.parse("||ads.com^\$script,~script"))
        assertNull(NetworkRule.parse("||ads.com^\$redirect=noopjs"))
        assertNull(NetworkRule.parse("/advert[0-9]+/"))
        assertNull(ContentBlocker.parseLine("||example.com^\$domain=news.com"))
        assertNull(ContentBlocker.parseLine("||example.com^/ads/*"))
        assertNull(ContentBlocker.parseLine("||example.com^\$~third-party"))
    }

    @Test fun typeOptionsOnlyBlockMatchingTypes() {
        val rules = NetworkRules.fromLines(listOf("||ads.com/x\$script", "/banner/*\$image,~third-party"))
        val js = NetworkRule.typeOf("https://ads.com/x.js", "*/*")
        assertEquals(NetworkRule.SCRIPT, js)
        assertEquals(true, rules.decision("https://ads.com/x.js", "ads.com", "news.com", true, js))
        assertNull(rules.decision("https://ads.com/x.png", "ads.com", "news.com", true, NetworkRule.IMAGE))
        // Unknown type never meets a type-limited block.
        assertNull(rules.decision("https://ads.com/x?y", "ads.com", "news.com", true, 0))
        val img = NetworkRule.typeOf("https://news.com/banner/a", "image/avif,image/webp,*/*")
        assertEquals(true, rules.decision("https://news.com/banner/a", "news.com", "news.com", false, img))
    }

    @Test fun negatedTypesAndUnknownTypeExceptions() {
        val rules = NetworkRules.fromLines(listOf("||ads.com^\$~image", "@@||ads.com/ok\$script"))
        assertEquals(true, rules.decision("https://ads.com/a.js", "ads.com", "news.com", true, NetworkRule.SCRIPT))
        assertNull(rules.decision("https://ads.com/a.png", "ads.com", "news.com", true, NetworkRule.IMAGE))
        // An exception still applies when the type is unknown, so a guess never breaks a page.
        assertEquals(false, rules.decision("https://ads.com/ok", "ads.com", "news.com", true, 0))
    }

    @Test fun importantBeatsExceptions() {
        val rules = NetworkRules.fromLines(listOf("||ads.com^\$important", "@@||ads.com^"))
        assertEquals(true, rules.decision("https://ads.com/a", "ads.com", "news.com", true))
    }

    @Test fun matchCaseAndPartyAliases() {
        val rules = NetworkRules.fromLines(listOf("/AdServe/*\$match-case,1p"))
        assertEquals(true, rules.decision("https://n.com/AdServe/a", "n.com", "n.com", false))
        assertNull(rules.decision("https://n.com/adserve/a", "n.com", "n.com", false))
        assertNull(rules.decision("https://x.com/AdServe/a", "x.com", "n.com", true))
    }

    @Test fun tokenIndexFindsHostlessRules() {
        val rules = NetworkRules.fromLines(listOf("/pagead/*", "/ads.", "|https://track.", "/x*y/z"))
        assertEquals(true, rules.decision("https://a.com/PageAd/x", "a.com", "a.com", false))
        assertEquals(true, rules.decision("https://a.com/ads.js", "a.com", "a.com", false))
        assertEquals(true, rules.decision("https://track.b.com/p", "track.b.com", "a.com", true))
        // The token must appear whole: a longer run around it is not a match.
        assertNull(rules.decision("https://a.com/mypagead/x", "a.com", "a.com", false))
        assertEquals(true, rules.decision("https://a.com/x1y/z", "a.com", "a.com", false))
    }

    @Test fun aRuleIsDecodedOnceAndKept() {
        // The rule holds its compiled pattern in a lazy field, so the object has to stay: a new one per request
        // would compile the same regex again on every request that reaches that rule.
        val rules = NetworkRules.fromLines(listOf("/pagead/*"))
        assertSame(rules.payload.read(0), rules.payload.read(0))
    }

    @Test fun aRuleThatDoesNotDecodeIsSkipped() {
        // Four bytes are a flags field without the rest of the rule: the payload is damaged, the set is not.
        // A start reads the bytes back as they are, so the damage reaches the request that asks for the rule.
        val broken = NetworkRules(RulePayload(byteArrayOf(0, 0, 0, 1), intArrayOf(0)), emptyMap(), emptyMap(),
            intArrayOf(0))
        assertNull(broken.decision("https://ads.example.com/x.js", "ads.example.com", "example.com", true))
    }
}
