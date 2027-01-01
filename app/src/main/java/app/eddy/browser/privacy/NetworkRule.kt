package app.eddy.browser.privacy

/** Conservative subset of Adblock network syntax. Unsupported options never become broader blocks. */
/**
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
 * Built from parsed rules, never from text on the start path: [fromLines] is for the download, [merge] joins
 * what the segments hold. Parsing 14 600 list lines cost 1 300 ms on the tablet, building the index out of
 * stored records costs a fraction of that.
 */
internal class NetworkRules internal constructor(private val rules: List<NetworkRule>) {
    private val byDomain = HashMap<String, MutableList<NetworkRule>>()
    private val byToken = HashMap<String, MutableList<NetworkRule>>()
    private val untokened = ArrayList<NetworkRule>()

    /** Number of rules, for diagnostics and for the merged file. */
    val size: Int get() = rules.size

    init {
        for (rule in rules) {
            when {
                rule.domain != null -> byDomain.getOrPut(rule.domain) { ArrayList(1) }.add(rule)
                rule.token != null -> byToken.getOrPut(rule.token) { ArrayList(1) }.add(rule)
                else -> untokened.add(rule)
            }
        }
    }

    /** Every rule once, in the order the lists had them: writing them to the file needs exactly that. */
    fun forEachRule(action: (NetworkRule) -> Unit) = rules.forEach(action)

    /** true blocks, false allows (an exception matched), null means no rule applies. */
    fun decision(url: String, host: String, pageHost: String, thirdParty: Boolean, type: Int = 0): Boolean? {
        var blocked = false
        var allowed = false
        // Returns true when an $important block matched: it wins over every exception.
        fun scan(rules: List<NetworkRule>?): Boolean {
            rules?.forEach { rule ->
                if (!rule.matches(url, pageHost, thirdParty, type)) return@forEach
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
                    val t = lower.substring(start, end)
                    if (seen.add(t) && scan(byToken[t])) return true
                }
            }
        }
        return if (allowed) false else if (blocked) true else null
    }

    companion object {
        val Empty = NetworkRules(emptyList())

        /** Parses list text. The expensive path, and the one a start no longer takes. */
        fun fromLines(lines: Iterable<String>): NetworkRules {
            val rules = ArrayList<NetworkRule>()
            for (line in lines) NetworkRule.parse(line)?.let(rules::add)
            return if (rules.isEmpty()) Empty else NetworkRules(rules)
        }

        /** Union of several sets: two overlapping lists carry the same line twice. */
        fun merge(sets: Iterable<NetworkRules>): NetworkRules {
            val seen = HashSet<String>()
            val rules = ArrayList<NetworkRule>()
            for (set in sets) set.forEachRule { rule -> if (seen.add(rule.key())) rules.add(rule) }
            return if (rules.isEmpty()) Empty else NetworkRules(rules)
        }
    }
}
