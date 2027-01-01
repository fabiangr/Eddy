package app.eddy.browser.privacy

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * Conservative subset of Adblock network syntax. Unsupported options never become broader blocks.
 *
 * One network rule, already parsed. The fields are readable on purpose: the compiled file stores the
 * parser result, so a later start rebuilds the rule without running the parser over the list text again.
 * Two lists that carry the same line must not double it, which is what [key] is for.
 */
internal class NetworkRule internal constructor(
    val domain: String?,
    val exception: Boolean,
    val important: Boolean,
    /** Letters-and-digits run every matching URL contains whole; null when the pattern has none. */
    val token: String?,
    /** The pattern without its anchor and without its options: what the file stores. */
    internal val source: String,
    /** Where [source] has to start matching; see the anchor constants. */
    internal val anchor: Int,
    internal val matchCase: Boolean,
    internal val types: Int,
    internal val thirdParty: Boolean?,
    internal val includedPages: List<String>,
    internal val excludedPages: List<String>,
) {

    /** Identity of the rule: everything the parser decided, so the merge can drop a repeated line. */
    internal fun key(): String = buildString {
        append(if (exception) '@' else '+').append(types).append(',')
        append(thirdParty).append(',').append(if (important) '!' else '.').append(if (matchCase) 'C' else 'c')
        append(',').append(domain).append(',').append(token).append(',').append(anchor)
        append(',').append(source)
        for (page in includedPages) append(",in:").append(page)
        for (page in excludedPages) append(",ex:").append(page)
    }
    // Big lists hold thousands of rules for hosts a user never visits; compile each only when first needed.
    private val pattern by lazy {
        val expression = expression()
        if (matchCase) Regex(expression) else Regex(expression, RegexOption.IGNORE_CASE)
    }

    /**
     * The regex for [source]. Built on the first request that needs it, not when the file is read: storing
     * this string would have made the compiled file 2 MB bigger, and most rules never match anything.
     */
    private fun expression(): String = buildString {
        when (anchor) {
            HOST -> append("^[a-z][a-z0-9+.-]*://(?:[^/?#]+\\.)?")
            START -> append('^')
        }
        source.forEachIndexed { index, char ->
            when (char) {
                '*' -> append(".*")
                '^' -> append("(?:[^a-zA-Z0-9_.%\\\\-]|$)")
                '|' -> if (index == source.lastIndex) append('$') else append("\\|")
                else -> append(Regex.escape(char.toString()))
            }
        }
    }

    /** The rule as bytes: what the compiled file stores, so a later start does not parse the line again. */
    internal fun writeTo(out: DataOutputStream) {
        var flags = 0
        if (exception) flags = flags or EXCEPTION
        if (important) flags = flags or IMPORTANT
        if (matchCase) flags = flags or MATCH_CASE
        out.writeInt(flags)
        out.writeInt(types)
        out.writeInt(when (thirdParty) { null -> -1; true -> 1; false -> 0 })
        out.writeInt(anchor)
        writeString(out, domain)
        writeString(out, token)
        writeString(out, source)
        writePages(out, includedPages)
        writePages(out, excludedPages)
    }

    fun matches(url: String, pageHost: String, thirdParty: Boolean, type: Int = 0): Boolean =
        typeMatches(type) && (this.thirdParty == null || this.thirdParty == thirdParty) &&
            (includedPages.isEmpty() || includedPages.any { within(pageHost, it) }) &&
            excludedPages.none { within(pageHost, it) } && pattern.containsMatchIn(url)

    // A request of unknown type passes type-limited exceptions but never type-limited blocks.
    private fun typeMatches(type: Int) = types == ALL || if (type == 0) exception else types and type != 0

    companion object {
        const val SCRIPT = 1
        const val IMAGE = 2
        const val STYLESHEET = 4
        const val XHR = 8
        const val SUBDOCUMENT = 16
        const val MEDIA = 32
        const val FONT = 64
        const val OBJECT = 128
        const val PING = 256
        const val WEBSOCKET = 512
        const val OTHER = 1024
        private const val ALL = 2047

        /** Source starts after the host: `||ads.example.com` matches that host and its subdomains. */
        internal const val HOST = 0

        /** Source is anchored at the start of the URL: `|https://track.`. */
        internal const val START = 1

        /** Source matches anywhere in the URL: `/pagead/`. */
        internal const val PLAIN = 2
        private val TYPE_OPTIONS = mapOf(
            "script" to SCRIPT, "image" to IMAGE, "stylesheet" to STYLESHEET, "css" to STYLESHEET,
            "xmlhttprequest" to XHR, "xhr" to XHR, "subdocument" to SUBDOCUMENT, "frame" to SUBDOCUMENT,
            "media" to MEDIA, "font" to FONT, "object" to OBJECT, "ping" to PING, "beacon" to PING,
            "websocket" to WEBSOCKET, "other" to OTHER,
        )
        private val IMAGE_EXT = setOf("png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "bmp")
        private val FONT_EXT = setOf("woff", "woff2", "ttf", "otf", "eot")
        private val MEDIA_EXT = setOf("mp4", "webm", "mp3", "m4a", "ogg", "wav", "m3u8", "mpd")

        private const val EXCEPTION = 1
        private const val IMPORTANT = 2
        private const val MATCH_CASE = 4

        /** No rule names more pages than this in `$domain=`; the bound keeps a damaged count from sizing an array. */
        private const val MAX_PAGES = 10_000

        internal fun writeString(out: DataOutputStream, value: String?) {
            if (value == null) {
                out.writeInt(-1)
                return
            }
            val bytes = value.toByteArray(Charsets.UTF_8)
            out.writeInt(bytes.size)
            out.write(bytes)
        }

        private fun writePages(out: DataOutputStream, pages: List<String>) {
            out.writeInt(pages.size)
            for (page in pages) writeString(out, page)
        }

        /**
         * Reads a rule that [writeTo] wrote, straight out of the payload at [at]. A field that runs past the end
         * of the payload throws: [RulePayload.read] turns that into a rule that is skipped.
         */
        internal fun read(payload: ByteArray, at: Int): NetworkRule {
            var cursor = at
            fun int(): Int {
                val value = readInt(payload, cursor)
                cursor += 4
                return value
            }
            // Null stays null: a rule without a host is not a rule with an empty host.
            fun string(): String? {
                val length = int()
                if (length < 0) return null
                val value = String(payload, cursor, length, Charsets.UTF_8)
                cursor += length
                return value
            }
            fun strings(): List<String> {
                // A count out of the payload is bounded like every other count in the file: without this a
                // damaged int would size an ArrayList before the first page name is read.
                val count = int()
                require(count in 0..MAX_PAGES) { "pages" }
                if (count == 0) return emptyList()
                val list = ArrayList<String>(count)
                repeat(count) { list.add(string().orEmpty()) }
                return list
            }
            val flags = int()
            val types = int()
            require(types in 1..ALL) { "types" }
            val party = int()
            val thirdParty = if (party == -1) null else party == 1
            val anchor = int()
            require(anchor in 0..2) { "anchor" }
            val domain = string()
            val token = string()
            val source = string().orEmpty()
            val included = strings()
            val excluded = strings()
            return NetworkRule(domain, flags and EXCEPTION != 0, flags and IMPORTANT != 0, token, source, anchor,
                flags and MATCH_CASE != 0, types, thirdParty, included, excluded)
        }

        private fun within(host: String, domain: String) = host == domain || host.endsWith(".$domain")

        /**
         * Best guess at a subresource's type from what WebView hands over: the Accept header and the file extension.
         * Scripts, fetches and beacons all send a bare Accept, so anything without a telling extension is 0 (unknown).
         */
        fun typeOf(url: String, accept: String): Int {
            val ext = url.substringBefore('#').substringBefore('?').substringAfterLast('/').substringAfterLast('.', "").lowercase()
            return when {
                accept.startsWith("image/") || ext in IMAGE_EXT -> IMAGE
                accept.startsWith("text/css") || ext == "css" -> STYLESHEET
                accept.startsWith("text/html") -> SUBDOCUMENT
                ext == "js" || ext == "mjs" -> SCRIPT
                ext in FONT_EXT -> FONT
                ext in MEDIA_EXT -> MEDIA
                else -> 0
            }
        }

        /** Calls [run] with the bounds of each letters-and-digits run in [s]. */
        inline fun runs(s: String, run: (start: Int, end: Int) -> Unit) {
            var i = 0
            while (i < s.length) {
                if (!s[i].isLetterOrDigit()) { i++; continue }
                val start = i
                while (i < s.length && s[i].isLetterOrDigit()) i++
                run(start, i)
            }
        }

        // A run next to `*` or the pattern's open end may continue in the URL, so only runs fenced by literals qualify.
        private fun tokenOf(body: String): String? {
            var best: String? = null
            runs(body) { start, end ->
                val fenced = start > 0 && body[start - 1] != '*' && end < body.length && body[end] != '*'
                if (fenced && end - start >= 3 && end - start > (best?.length ?: 0)) best = body.substring(start, end).lowercase()
            }
            return best
        }

        fun parse(raw: String): NetworkRule? {
            var text = raw.trim()
            val exception = text.startsWith("@@")
            if (exception) text = text.drop(2)
            if (text.isEmpty() || text.startsWith('!') || text.startsWith('#') || text.contains("##") || text.contains("#@#")) return null
            val parts = text.split('$', limit = 2)
            val body = parts[0]
            if (!body.startsWith("||") && !body.startsWith('/') && !body.startsWith("|http")) return null
            var thirdParty: Boolean? = null
            var included = emptyList<String>()
            var excluded = emptyList<String>()
            var important = false
            var matchCase = false
            var allowed = 0
            var denied = 0
            for (option in parts.getOrNull(1)?.split(',').orEmpty()) {
                val negated = option.startsWith('~')
                val type = TYPE_OPTIONS[option.removePrefix("~")]
                when {
                    type != null -> if (negated) denied = denied or type else allowed = allowed or type
                    option == "third-party" || option == "3p" -> thirdParty = true
                    option == "~third-party" || option == "first-party" || option == "1p" -> thirdParty = false
                    option == "important" && !exception -> important = true
                    option == "match-case" -> matchCase = true
                    option.startsWith("domain=") -> {
                        val domains = option.removePrefix("domain=").lowercase().split('|')
                        if (domains.any { it.removePrefix("~").isEmpty() }) return null
                        included = domains.filterNot { it.startsWith('~') }
                        excluded = domains.filter { it.startsWith('~') }.map { it.drop(1) }
                    }
                    else -> return null
                }
            }
            val types = (if (allowed == 0) ALL else allowed) and denied.inv()
            if (types == 0) return null
            val domain = if (body.startsWith("||")) {
                body.drop(2).takeWhile { it !in "^/*:|" }.lowercase()
                    .takeIf { ContentBlocker.parseLine(it) != null } ?: return null
            } else null
            // Slash-delimited regular expressions need a separate engine; do not reinterpret them as literals.
            if (body.startsWith('/') && body.endsWith('/')) return null
            val source = if (domain != null) body.drop(2) else body.removePrefix("|")
            val anchor = when {
                domain != null -> HOST
                body.startsWith('|') -> START
                else -> PLAIN
            }
            val token = if (domain == null) tokenOf(body) else null
            return NetworkRule(domain, exception, important, token, source, anchor, matchCase, types, thirdParty, included, excluded)
        }
    }
}

/**
 * Rules are indexed by host, or for host-less rules by a token their URL must contain, so a request only tries
 * the few rules that could match it instead of a whole subscription.
 *
 * The rules themselves stay bytes ([payload]). [byDomain], [byToken] and [untokened] hold positions into it, and
 * a rule becomes an object only when a request reaches it: building 14 600 of them at every start cost a second
 * on the tablet, while a session touches a few dozen rules at most. [CosmeticStore] reads the lists the same
 * way, and this is the same idea one level up.
 */
internal class NetworkRules internal constructor(
    internal val payload: RulePayload,
    internal val byDomain: Map<String, IntArray>,
    internal val byToken: Map<String, IntArray>,
    internal val untokened: IntArray,
) {
    /** Number of rules, for diagnostics and for the merged file. */
    val size: Int get() = payload.size

    /** true blocks, false allows (an exception matched), null means no rule applies. */
    fun decision(url: String, host: String, pageHost: String, thirdParty: Boolean, type: Int = 0): Boolean? {
        var blocked = false
        var allowed = false
        // Returns true when an $important block matched: it wins over every exception.
        fun scan(positions: IntArray?): Boolean {
            if (positions == null) return false
            for (position in positions) {
                // A rule whose bytes do not decode is skipped: one damaged rule costs one rule, not the page.
                val rule = payload.read(position) ?: continue
                if (!rule.matches(url, pageHost, thirdParty, type)) continue
                if (rule.exception) allowed = true else if (rule.important) return true else blocked = true
            }
            return false
        }
        if (scan(untokened)) return true
        var domain = host
        while (domain.contains('.')) {
            if (scan(byDomain[domain])) return true
            domain = domain.substringAfter('.')
        }
        if (byToken.isNotEmpty()) {
            val lower = url.lowercase()
            val seen = HashSet<String>()
            NetworkRule.runs(lower) { start, end ->
                if (end - start >= 3) {
                    val token = lower.substring(start, end)
                    if (seen.add(token) && scan(byToken[token])) return true
                }
            }
        }
        return if (allowed) false else if (blocked) true else null
    }

    companion object {
        val Empty = NetworkRules(RulePayload.Empty, emptyMap(), emptyMap(), IntArray(0))

        /**
         * Serialises parsed rules into the payload a start reads back, and indexes them on the way: the index
         * has to be stored too, or reading it would mean decoding every rule again.
         */
        fun of(rules: List<NetworkRule>): NetworkRules {
            if (rules.isEmpty()) return Empty
            val byDomain = HashMap<String, MutableList<Int>>()
            val byToken = HashMap<String, MutableList<Int>>()
            val untokened = ArrayList<Int>()
            for ((index, rule) in rules.withIndex()) {
                when {
                    rule.domain != null -> byDomain.getOrPut(rule.domain) { ArrayList(1) }.add(index)
                    rule.token != null -> byToken.getOrPut(rule.token) { ArrayList(1) }.add(index)
                    else -> untokened.add(index)
                }
            }
            return NetworkRules(
                RulePayload.of(rules), toPositions(byDomain), toPositions(byToken), untokened.toIntArray(),
            )
        }

        /** Parses list text. The expensive path, and the one a start no longer takes. */
        fun fromLines(lines: Iterable<String>): NetworkRules = of(lines.mapNotNull { NetworkRule.parse(it) })

        /** Union of several sets: two overlapping lists carry the same line twice. */
        fun merge(sets: Iterable<NetworkRules>): NetworkRules {
            val seen = HashSet<String>()
            val rules = ArrayList<NetworkRule>()
            for (set in sets) {
                for (index in 0 until set.size) {
                    val rule = set.payload.read(index) ?: continue
                    if (seen.add(rule.key())) rules.add(rule)
                }
            }
            return of(rules)
        }

        private fun toPositions(index: Map<String, MutableList<Int>>): Map<String, IntArray> =
            if (index.isEmpty()) emptyMap() else index.mapValues { it.value.toIntArray() }
    }
}

/** Reads a big-endian int out of a payload. The one place that knows the byte order of the compiled file. */
internal fun readInt(data: ByteArray, at: Int): Int =
    ((data[at].toInt() and 0xFF) shl 24) or ((data[at + 1].toInt() and 0xFF) shl 16) or
        ((data[at + 2].toInt() and 0xFF) shl 8) or (data[at + 3].toInt() and 0xFF)

/**
 * The rules of one set as bytes: one payload, plus where each rule starts in it. The file stores exactly this,
 * and a rule is decoded only when a request asks for it.
 */
internal class RulePayload(private val data: ByteArray, private val offsets: IntArray) {

    val size: Int get() = offsets.size - 1

    /**
     * One slot per rule, filled on first use: a rule holds its compiled pattern in a lazy field, so the object
     * has to outlive the request. Without this a session with 14 600 rules would compile the same regex again
     * for every request that reaches it. Two threads may decode the same index at once and write the same
     * value; references are published atomically.
     */
    private val decoded = arrayOfNulls<NetworkRule>(size)

    /**
     * The rule at [index], or null when its bytes do not decode: one damaged rule costs one rule. Same answer
     * as [CosmeticStore.entries] gives for a damaged selector, so the caller never sees a throw from this file.
     */
    fun read(index: Int): NetworkRule? {
        // An index outside the payload is damaged data like any other; it must not become an array access.
        if (index !in decoded.indices) return null
        return decoded[index] ?: decode(index)
    }

    private fun decode(index: Int): NetworkRule? =
        runCatching { NetworkRule.read(data, offsets[index]) }.getOrNull()?.also { decoded[index] = it }

    /** Count, blob, offsets: the layout of one rule set in the compiled file. */
    fun writeTo(out: DataOutputStream) {
        out.writeInt(size)
        out.writeInt(data.size)
        out.write(data)
        for (offset in offsets) out.writeInt(offset)
    }

    companion object {
        val Empty = RulePayload(ByteArray(0), intArrayOf(0))

        /** The rules one after another, with the offset of each of them. */
        fun of(rules: List<NetworkRule>): RulePayload {
            if (rules.isEmpty()) return Empty
            val bytes = ByteArrayOutputStream(rules.size * 48)
            val offsets = IntArray(rules.size + 1)
            val out = DataOutputStream(bytes)
            for ((index, rule) in rules.withIndex()) {
                offsets[index] = bytes.size()
                rule.writeTo(out)
            }
            out.flush()
            offsets[rules.size] = bytes.size()
            return RulePayload(bytes.toByteArray(), offsets)
        }
    }
}
