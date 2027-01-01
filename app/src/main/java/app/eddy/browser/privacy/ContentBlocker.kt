package app.eddy.browser.privacy

import android.content.Context
import android.util.Log
import app.eddy.browser.data.models.FilterList
import app.eddy.browser.util.UrlUtils
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FilterInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream

/**
 * Request blocker with domain blobs and domain-indexed URL rules.
 *
 * Three parsers share every line: [CosmeticRule] for element hiding (`domain##selector`), [parseLine]
 * for domains and [NetworkRule] for URL rules.
 *
 * Everything a full parse produces is stored twice: once per list (`<id>.v3.seg`) and once merged
 * (`rules.v3.bin`). A start reads the merged file, so it never touches list text. A list update parses only
 * the lists that were downloaded and merges the segments, so the 9 MB of text are no longer parsed on every
 * update either.
 */
class ContentBlocker(private val context: Context, private val scope: CoroutineScope) {

    private data class Rules(val ads: DomainSet, val trackers: DomainSet,
        val adUrls: NetworkRules = NetworkRules(emptyList()),
        val trackerUrls: NetworkRules = NetworkRules(emptyList()),
        val cosmetic: CosmeticRules = CosmeticIndex.Empty)

    @Volatile private var rules = Rules(DomainSet.Empty, DomainSet.Empty)
    /** Bumped whenever [rules] is replaced; see [cosmeticGeneration]. */
    @Volatile private var generation = 0
    private val _generations = MutableStateFlow(0)
    /** Every new rule set, so a page prepared before its rules existed can still get its element hiding. */
    val generations: StateFlow<Int> = _generations
    private val firstLoad = CountDownLatch(1)
    private val mutex = Mutex()
    private val cacheDir = File(context.filesDir, "filters").apply { mkdirs() }

    private val _ruleCount = MutableStateFlow(0)
    /** Hosts in the current set, not rules of every kind: the settings screen shows this number. */
    val ruleCount: StateFlow<Int> = _ruleCount
    private val _updating = MutableStateFlow(false)
    val updating: StateFlow<Boolean> = _updating

    /** Lifetime totals for the privacy report: counts only, never hosts or URLs. */
    private val stats = context.getSharedPreferences("privacy_stats", Context.MODE_PRIVATE)
    val blockedTotal = AtomicLong(stats.getLong(BLOCKED, 0))
    val strippedTotal = AtomicLong(stats.getLong(STRIPPED, 0))
    val statsSince: Long = stats.getLong(SINCE, 0).takeIf { it > 0 }
        ?: System.currentTimeMillis().also { stats.edit().putLong(SINCE, it).apply() }

    fun saveStats() = stats.edit().putLong(BLOCKED, blockedTotal.get()).putLong(STRIPPED, strippedTotal.get()).apply()

    fun isBlocked(host: String, ads: Boolean, trackers: Boolean): Boolean {
        if (!ads && !trackers) return false
        awaitFirstLoad()
        val r = rules
        // Every suffix from the whole host down to the top-level domain, compared in place: no substring
        // per host, no allocation per request.
        var at = 0
        while (at < host.length) {
            if (ads && r.ads.contains(host, at)) return true
            if (trackers && r.trackers.contains(host, at)) return true
            val dot = host.indexOf('.', at)
            if (dot < 0) return false
            at = dot + 1
        }
        return false
    }

    /** URL rules can block same-site resources; domain-only lists retain their third-party safeguard. */
    fun isRequestBlocked(url: String, host: String, pageHost: String, ads: Boolean, trackers: Boolean, type: Int = 0): Boolean {
        if (!ads && !trackers) return false
        awaitFirstLoad()
        val current = rules
        val thirdParty = isThirdParty(host, pageHost)
        val adDecision = if (ads) current.adUrls.decision(url, host, pageHost, thirdParty, type) else null
        val trackerDecision = if (trackers) current.trackerUrls.decision(url, host, pageHost, thirdParty, type) else null
        if (adDecision == false || trackerDecision == false) return false
        return adDecision == true || trackerDecision == true ||
            (thirdParty && isBlocked(host, ads, trackers))
    }

    /**
     * Page requests wait here, so only until the small bundled lists are in. Loading the compiled set or
     * merging the segments takes a fraction of a second; requests made before that ends are filtered by
     * the bundled lists alone.
     */
    private fun awaitFirstLoad() {
        if (firstLoad.count > 0L) firstLoad.await(FIRST_LOAD_TIMEOUT_S, TimeUnit.SECONDS)
    }

    fun reload(lists: List<FilterList>) {
        scope.launch(Dispatchers.IO) { loadFromCache(lists) }
    }

    private suspend fun loadFromCache(lists: List<FilterList>) = mutex.withLock {
        try {
            // The merged set from the last rebuild: one read, no parsing, no waiting for pages.
            if (loadCompiled(lists)) {
                firstLoad.countDown()
                return@withLock
            }
            // The bundled lists are parsed here and handed on to the merge below, so a start that finds no
            // merged file opens them once instead of twice.
            val bundled = HashMap<String, CompiledRules.Snapshot>()
            if (firstLoad.count > 0L) {
                for (list in lists) {
                    if (!list.enabled || !list.url.startsWith(ASSET_PREFIX)) continue
                    parseAsset(list)?.let { bundled[list.id] = it }
                }
                install(merge(bundled.values.toList()).toRules())
                firstLoad.countDown()
            }
            rebuild(lists, bundled)
        } finally { firstLoad.countDown() }
    }

    /**
     * Builds the merged set from the per-list segments and stores it. Runs after a list update, after an
     * app update and on the first start that finds no merged file. [bundled] holds the lists the caller has
     * already parsed out of the APK for the first load.
     */
    private fun rebuild(lists: List<FilterList>, bundled: Map<String, CompiledRules.Snapshot> = emptyMap()) {
        val enabled = lists.filter { it.enabled }
        // A write that was killed leaves its temporary file behind; nothing else would remove it.
        CompiledRules.deleteTemporaries(cacheDir)
        val snapshots = ArrayList<CompiledRules.Snapshot>(enabled.size)
        for (list in enabled) {
            if (list.url.startsWith(ASSET_PREFIX)) {
                (bundled[list.id] ?: parseAsset(list))?.let(snapshots::add)
                continue
            }
            val stored = CompiledRules.readSegment(segmentFile(list))
            if (stored != null) {
                snapshots.add(stored)
                continue
            }
            // No segment yet: the text cache of the version before this one is the only copy of this list.
            val text = textCacheFile(list)
            if (text != null) {
                runCatching {
                    val parsed = parseText(text, list.tracker)
                    writeSegment(list, parsed)
                    text.delete()
                    snapshots.add(parsed)
                }.onFailure { Log.w("ContentBlocker", "list ${list.id} not readable: $it") }
            }
        }
        val merged = merge(snapshots)
        val ids = enabledIds(lists)
        runCatching { CompiledRules.write(mergedFile(), buildStamp(), ids, merged.ads, merged.trackers,
            merged.adUrls, merged.trackerUrls, merged.cosmetic) }
            .onFailure { Log.w("ContentBlocker", "rule set not compiled: $it", it) }
        // Load the file back and use what a cold start would use: same memory, and the write is proven.
        if (!loadCompiled(lists)) {
            Log.w("ContentBlocker", "merged set not readable right after writing it")
            install(merged.toRules())
        }
    }

    /** The parsed lists merged into one: what a rule set is made of, before it becomes [Rules]. */
    private class Merged(
        val ads: DomainSet,
        val trackers: DomainSet,
        val adUrls: List<String>,
        val trackerUrls: List<String>,
        val cosmetic: CosmeticRules,
    ) {
        fun toRules() = Rules(ads, trackers, NetworkRules(adUrls), NetworkRules(trackerUrls), cosmetic)
    }

    /** Bundles the parsed lists into one editable set; the same merge a list update runs. */
    private fun merge(snapshots: List<CompiledRules.Snapshot>): Merged = Merged(
        ads = DomainSet.merge(snapshots.map { it.ads }),
        trackers = DomainSet.merge(snapshots.map { it.trackers }),
        adUrls = distinct(snapshots.flatMap { it.adUrls }),
        trackerUrls = distinct(snapshots.flatMap { it.trackerUrls }),
        cosmetic = CosmeticIndex.merge(snapshots.map { it.cosmetic }),
    )

    private fun distinct(values: List<String>): List<String> =
        if (values.size < 2) values else LinkedHashSet(values).toList()

    private fun install(next: Rules) {
        rules = next
        generation++
        _generations.value = generation
        _ruleCount.value = next.ads.size + next.trackers.size
    }

    /** Downloads remote lists, stores what they contain, merges and reloads. Returns the number of failures. */
    suspend fun update(lists: List<FilterList>): Int = withContext(Dispatchers.IO) {
        _updating.value = true
        var failures = 0
        var changed = false
        try {
            for (list in lists) {
                if (!list.enabled || list.url.startsWith(ASSET_PREFIX)) continue
                runCatching { if (download(list)) changed = true }.onFailure {
                    failures++
                    Log.w("ContentBlocker", "list ${list.id} not downloaded: $it")
                }
            }
            // Nothing new on the server: the merged file from the last run is still the newest thing we have.
            if (changed || !mergedFile().isFile) loadFromCache(lists)
        } finally {
            _updating.value = false
        }
        failures
    }

    fun cachedRuleCount(list: FilterList): Int {
        // A bundled list is parsed out of the APK, so it has no count of its own.
        if (list.url.startsWith(ASSET_PREFIX)) return -1
        // 0 when the file is missing or damaged: the settings screen shows what it can read.
        return runCatching { ruleCountFile(list).readText().trim().toInt() }.getOrDefault(0)
    }

    fun deleteCache(list: FilterList) {
        segmentFile(list).delete()
        ruleCountFile(list).delete()
        etagFile(list).delete()
        for (file in legacyFiles(list)) file.delete()
        // The merged set still carries this list's rules. Dropping it here keeps that from depending on the
        // caller also removing the list: the file is rebuilt from the segments that are left.
        mergedFile().delete()
    }

    /**
     * Element-hiding CSS for [host], or null when no rule applies. Injected before the page renders, so it
     * never waits for the network-blocking decision of a single request.
     *
     * Deliberately does not wait for the first load: this is read on the main thread while a navigation
     * starts, where the multi-second merge of the downloaded lists would freeze the UI. [cosmeticGeneration]
     * tells the caller when an earlier answer has gone stale.
     */
    fun cosmeticCss(host: String): String? = rules.cosmetic.css(host)

    /** The `:has()` part of the same rules, for its own style node. */
    fun cosmeticCssHas(host: String): String? = rules.cosmetic.cssHas(host)

    /** Changes with every new rule set, so a tab can re-register its site CSS after a list update. */
    fun cosmeticGeneration(): Int = generation

    private fun fileId(list: FilterList) = list.id.filter { it.isLetterOrDigit() || it == '-' }

    /** The parsed form of one list. A start reads the merged file; a merge reads the segments. */
    private fun segmentFile(list: FilterList) = File(cacheDir, CompiledRules.segmentName(fileId(list)))

    /** Rules of the list, for the "n rules" line in the settings. */
    private fun ruleCountFile(list: FilterList) = File(cacheDir, "${fileId(list)}.count")

    /** What the server said about the version we hold, so the next check can be a conditional GET. */
    private fun etagFile(list: FilterList) = File(cacheDir, "${fileId(list)}.etag")

    private fun writeSegment(list: FilterList, snapshot: CompiledRules.Snapshot) {
        CompiledRules.write(segmentFile(list), buildStamp(), listOf(list.id), snapshot.ads, snapshot.trackers,
            snapshot.adUrls, snapshot.trackerUrls, snapshot.cosmetic)
        // Written here as well, so a list migrated from a text cache does not show up as 0 rules until
        // its next download, and so the number in the settings is rules instead of source lines.
        ruleCountFile(list).writeText(snapshot.ruleCount.toString())
    }

    /** The whole rule set as written by the last rebuild: nothing in it depends on the page. */
    private fun mergedFile() = File(cacheDir, CompiledRules.mergedName())

    /** Changes on install and on update: the bundled lists live in the APK. */
    private fun buildStamp(): Long = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime
    }.getOrDefault(0L)

    /**
     * Installs the merged rule set when it exists and matches this build and these lists. Returns false
     * otherwise, so the caller merges the segments and writes a new file.
     */
    private fun loadCompiled(lists: List<FilterList>): Boolean {
        val file = mergedFile()
        if (!file.isFile) return false
        // A refreshed or deleted list changes its segment; the merged file is then the older one. The times
        // come from the filesystem, so this stays a heuristic: a segment written within the same tick as the
        // file compares equal and leaves the older set in place until the next rebuild. Reading the merged
        // file is what makes the alternative - a stamp inside every segment - more expensive than the risk.
        if (file.lastModified() < newerSegmentTime(lists)) return false
        val snapshot = CompiledRules.read(file, buildStamp(), enabledIds(lists)) ?: return false
        // The URL rules carry the @@ exceptions, so they have to be there before the first page asks:
        // a request the lists allow must not be blocked because the rule set arrived in two steps.
        install(Rules(snapshot.ads, snapshot.trackers, NetworkRules(snapshot.adUrls),
            NetworkRules(snapshot.trackerUrls), snapshot.cosmetic))
        return true
    }

    /** The lists a merged file has to have been built from; the order does not matter, [CompiledRules.write] sorts them. */
    private fun enabledIds(lists: List<FilterList>) = lists.filter { it.enabled }.map { it.id }

    private fun newerSegmentTime(lists: List<FilterList>): Long {
        var newest = 0L
        for (list in lists) {
            if (!list.enabled || list.url.startsWith(ASSET_PREFIX)) continue
            for (file in legacyFiles(list) + segmentFile(list)) {
                val time = file.lastModified()
                if (time > newest) newest = time
            }
        }
        return newest
    }

    /** Text caches of the version before this one: superseded by the segments, read once to migrate. */
    private fun legacyFiles(list: FilterList) =
        listOf(cacheFile(list), legacyCacheFile(list), domCacheFile(list))

    private fun cacheFile(list: FilterList) = File(cacheDir, "${fileId(list)}.v2.rules")
    private fun legacyCacheFile(list: FilterList) = File(cacheDir, "${fileId(list)}.rules")
    private fun domCacheFile(list: FilterList) = File(cacheDir, "${fileId(list)}.dom")

    private fun textCacheFile(list: FilterList): File? = legacyFiles(list).firstOrNull { it.isFile }

    private fun parseAsset(list: FilterList): CompiledRules.Snapshot? = runCatching {
        context.assets.open(list.url.removePrefix(ASSET_PREFIX)).bufferedReader().use { reader ->
            parse(reader.lineSequence(), list.tracker)
        }
    }.onFailure { Log.w("ContentBlocker", "list ${list.id} not readable: $it") }.getOrNull()

    private fun parseText(file: File, tracker: Boolean): CompiledRules.Snapshot =
        file.bufferedReader().use { reader -> parse(reader.lineSequence(), tracker) }

    /**
     * One pass over one list. Cosmetic rules, domains and URL rules are tried in that order: a line belongs
     * to exactly one of them, and every parser is strict about what it accepts.
     */
    private fun parse(lines: Sequence<String>, tracker: Boolean): CompiledRules.Snapshot {
        val ads = HashSet<String>()
        val trackers = HashSet<String>()
        val adUrls = ArrayList<String>()
        val trackerUrls = ArrayList<String>()
        val cosmetic = ArrayList<CosmeticRule>()
        val target = if (tracker) trackers else ads
        val urls = if (tracker) trackerUrls else adUrls
        lines.forEach { line ->
            val rule = CosmeticRule.parse(line)
            if (rule != null) {
                cosmetic.add(rule)
            } else {
                val domain = parseLine(line)
                if (domain != null) target.add(domain)
                else if (NetworkRule.parse(line) != null) urls.add(line)
            }
        }
        return CompiledRules.Snapshot(
            emptyList(), DomainSet.build(ads), DomainSet.build(trackers), adUrls, trackerUrls,
            CosmeticIndex.build(cosmetic),
        )
    }

    /**
     * Downloads one list, parses it straight into its segment and drops the text. Returns false when the
     * server says the list has not changed since the last download, so nothing is parsed and nothing is
     * merged: a daily check costs five conditional GETs instead of 9 MB of list text.
     */
    private fun download(list: FilterList): Boolean {
        val etag = etagFile(list)
        val conn = URL(list.url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15_000
        conn.readTimeout = 30_000
        conn.setRequestProperty("Accept-Encoding", "gzip")
        try {
            // Only ask conditionally when we still hold a readable parse of that list: a segment we
            // cannot read would answer 304 for ever, and the list would stay missing until it changes
            // upstream.
            val segmentReadable = CompiledRules.readSegment(segmentFile(list)) != null
            val stored = etag.takeIf { segmentReadable && it.isFile }?.readText()?.trim().orEmpty()
            if (stored.isNotEmpty()) conn.setRequestProperty("If-None-Match", stored)
            if (conn.responseCode == HttpURLConnection.HTTP_NOT_MODIFIED) return false
            check(conn.responseCode == 200) { "HTTP ${conn.responseCode}" }
            // A declared length is the compressed body when the server gzips it and -1 when it says nothing;
            // the read below counts the bytes the decompressor hands out.
            check(conn.contentLengthLong <= MAX_LIST_BYTES) { "declared size ${conn.contentLengthLong}" }
            val raw = CappedInputStream(if (conn.contentEncoding == "gzip") GZIPInputStream(conn.inputStream) else conn.inputStream, MAX_LIST_BYTES)
            var lines = 0
            val parsed = raw.bufferedReader().use { reader ->
                parse(reader.lineSequence().onEach { lines++ }, list.tracker)
            }
            // Every rule type counts: a list with nothing but URL or element-hiding rules is not empty.
            check(parsed.ruleCount > 0) { "empty list" }
            writeSegment(list, parsed)
            conn.getHeaderField("ETag")?.takeIf { it.isNotBlank() }?.let { etag.writeText(it) }
            // The text caches of the older version are superseded by the segment.
            for (file in legacyFiles(list)) file.delete()
            return true
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        const val ASSET_PREFIX = "asset://"

        /**
         * Bytes one list may unpack to. A source that is broken or no longer the one the user subscribed to can
         * hand out data without end, and every domain Eddy keeps is held for the whole session.
         */
        internal const val MAX_LIST_BYTES = 32L * 1024 * 1024

        private const val FIRST_LOAD_TIMEOUT_S = 20L
        private const val BLOCKED = "blocked"
        private const val STRIPPED = "stripped"
        private const val SINCE = "since"
        private val whitespace = Regex("\\s+")
        private val hostsSinks = setOf("0.0.0.0", "127.0.0.1", "::1", "::")

        /** Understands hosts files, plain domain lists and the simple `||domain^` Adblock form. */
        fun parseLine(raw: String): String? {
            var l = raw.trim()
            if (l.isEmpty() || l[0] == '#' || l[0] == '!' || l[0] == '[' || l.startsWith("@@") || l.contains("##")) return null
            val hash = l.indexOf('#')
            // A hosts comment follows a space; "site.com#@#.ad" is a cosmetic rule, not a site to block.
            if (hash > 0 && !l[hash - 1].isWhitespace()) return null
            if (hash > 0) l = l.substring(0, hash).trim()
            val candidate = when {
                l.startsWith("||") -> {
                    val end = l.indexOfAny(charArrayOf('^', '/', '$', '*', ':'), 2)
                    val rest = if (end < 0) "" else l.substring(end)
                    // Never flatten paths or scoped options into an unconditional domain block.
                    if (rest != "" && rest != "^" && rest != "^\$third-party" && rest != "\$third-party") return null
                    l.substring(2, if (end < 0) l.length else end)
                }
                else -> {
                    val parts = l.split(whitespace)
                    when {
                        parts.size >= 2 && parts[0] in hostsSinks -> parts[1]
                        parts.size == 1 -> parts[0]
                        else -> return null
                    }
                }
            }.lowercase()
            return candidate.takeIf { isDomain(it) && it != "localhost.localdomain" }
        }

        // Runs on every line of every list; a regex here costs seconds at startup on Android.
        // The length bound is the DNS one, and it is also what a stored host can carry: a longer entry would
        // be dropped when the set is written, so it must not be accepted here either.
        internal fun isDomain(s: String): Boolean = s.length in 1..253 && '.' in s &&
            s.any { it !in '0'..'9' && it != '.' } &&
            s.split('.').all { label ->
                label.isNotEmpty() && label.first() != '-' && label.last() != '-' &&
                    label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
            }

        /**
         * Keeps the domains, URL rules and element-hiding rules a downloaded list offers and drops what Eddy cannot use.
         * Reading stops with an [IllegalStateException] past [maxBytes] bytes as they leave [source], before a line
         * is assembled, so a body that never sends a line break cannot be buffered first.
         */
        internal fun readDomains(source: InputStream, maxBytes: Long = MAX_LIST_BYTES): LinkedHashSet<String> {
            val domains = LinkedHashSet<String>()
            CappedInputStream(source, maxBytes).bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    val trimmed = line.trim()
                    val domain = parseLine(trimmed)
                    if (domain != null) domains.add(domain)
                    else if (NetworkRule.parse(trimmed) != null) domains.add(trimmed)
                    else if (CosmeticRule.parse(trimmed) != null) domains.add(trimmed)
                }
            }
            return domains
        }

        /** Counts the bytes that come out of the stream and fails once [maxBytes] are passed. */
        private class CappedInputStream(source: InputStream, private val maxBytes: Long) : FilterInputStream(source) {
            private var read = 0L

            private fun count(bytes: Long) {
                read += bytes
                check(read <= maxBytes) { "list exceeds $maxBytes bytes" }
            }

            override fun read(): Int = super.read().also { if (it >= 0) count(1L) }

            override fun read(b: ByteArray, off: Int, len: Int): Int =
                super.read(b, off, len).also { if (it > 0) count(it.toLong()) }

            override fun skip(n: Long): Long = super.skip(n).also { if (it > 0) count(it) }
        }

        /** Same-site requests are never blocked so a blocked vendor's own website keeps working. */
        fun isThirdParty(requestHost: String, pageHost: String) =
            pageHost.isNotEmpty() && !UrlUtils.sameSite(requestHost, pageHost)
    }
}
