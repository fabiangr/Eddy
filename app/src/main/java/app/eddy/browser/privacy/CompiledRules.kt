package app.eddy.browser.privacy

import java.io.BufferedOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * The compiled rule set: what a full parse of the downloaded lists produces, written once and read back on
 * the next start instead of parsing 431 000 lines again.
 *
 * A cold start used to spend its time turning text into rules: extracting 281 000 domains, validating them,
 * parsing 14 000 network rules and 28 000 element-hiding rules. None of that changes between two starts with
 * the same lists, so the result is stored here: front-coded domain sets, the network rules as their line
 * text and the element hiding grouped by domain.
 *
 * The same layout is written once per list as well (`<id>.v3.seg`). A list update then parses only the list
 * that changed and merges the segments, instead of turning all 9 MB of list text into rules again.
 *
 * The file is only a cache. Anything unexpected - wrong version, different app build, truncated file - makes
 * [read] return null and the caller builds the rule set again.
 */
internal object CompiledRules {

    private const val VERSION = 3

    /** One bit each, so a rule costs one int for its flags instead of three booleans. */
    private const val EXCEPTION = 1
    private const val IMPORTANT = 2
    private const val MATCH_CASE = 4

    /** Every type bit set: what a rule without a type option allows. */
    private const val ALL_TYPES = 2047

    /** Larger than any real list: a corrupt counter must not make us allocate gigabytes. */
    private const val MAX_COUNT = 2_000_000

    /** A temporary file older than this belongs to a write that was killed, not to one that is running. */
    private const val STALE_TEMP_MS = 60L * 60 * 1000

    /**
     * Removes temporary files a killed write left behind. [write] deletes its own when it fails, but a process
     * that dies mid-write leaves one, and nothing else would ever remove it. Only files older than
     * [STALE_TEMP_MS] are touched: a write that runs right now keeps its file.
     */
    fun deleteTemporaries(directory: File) {
        val cutoff = System.currentTimeMillis() - STALE_TEMP_MS
        for (file in directory.listFiles().orEmpty()) {
            if (file.name.endsWith(".tmp") && file.lastModified() < cutoff) file.delete()
        }
    }

    /**
     * Names of the files this format writes. The version is part of the name, so a new layout starts from an
     * empty cache instead of reading its predecessor's bytes - and the format is the only place that has to
     * know which version is current.
     */
    fun mergedName() = "rules.v$VERSION.bin"

    fun segmentName(listId: String) = "$listId.v$VERSION.seg"

    class Snapshot(
        val listIds: List<String>,
        val ads: DomainSet,
        val trackers: DomainSet,
        val adRules: NetworkRules,
        val trackerRules: NetworkRules,
        val cosmetic: CosmeticRules,
    ) {
        /**
         * Rules of every kind, which is what the list screen reports for a list. Counting only the
         * domains would call a list with nothing but URL or element-hiding rules empty.
         */
        val ruleCount: Int get() = ads.size + trackers.size + adRules.size + trackerRules.size + cosmetic.size
    }

    /**
     * Writes [file] atomically. [appStamp] ties the file to the installed build: the bundled lists live in
     * the APK, so a new version may ship different ones without touching the downloaded lists.
     */
    fun write(
        file: File,
        appStamp: Long,
        listIds: List<String>,
        ads: DomainSet,
        trackers: DomainSet,
        adRules: NetworkRules,
        trackerRules: NetworkRules,
        cosmetic: CosmeticRules,
    ) {
        // Its own temp file and an atomic replace: two rule sets can be compiled at the same time (a
        // reload and a list update), and neither may delete the other's finished file.
        val tmp = File.createTempFile(file.name, ".tmp", file.parentFile)
        try {
            DataOutputStream(BufferedOutputStream(tmp.outputStream(), 1 shl 16)).use { out ->
                out.writeInt(VERSION)
                out.writeLong(appStamp)
                out.writeInt(listIds.size)
                for (id in listIds.sorted()) out.str(id)
                writeDomainSet(out, ads)
                writeDomainSet(out, trackers)
                writeRules(out, adRules)
                writeRules(out, trackerRules)
                writeCosmetic(out, cosmetic)
            }
            try {
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
            } catch (e: AtomicMoveNotSupportedException) {
                // A provider without an atomic move: the temporary file lies in the same directory, so
                // this is the same move with the only guarantee that platform offers.
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (t: Throwable) {
            // A failed write, e.g. on a full disk, must not leave its temp file behind: nothing deletes it.
            tmp.delete()
            throw t
        }
    }

    /**
     * The stored rule set, or null when the file is missing, from another build, damaged, or built from
     * a different set of lists. Such a file is not a cache hit: a list that was turned off would keep
     * blocking, and a list that was turned on again would stay out, also when its server answers 304.
     */
    fun read(file: File, appStamp: Long, listIds: List<String>): Snapshot? {
        val snapshot = readInternal(file, appStamp) ?: return null
        return snapshot.takeIf { it.listIds == listIds.sorted() }
    }

    /**
     * Reads a per-list segment. The build stamp is stored but not required: a new APK must not throw away
     * the parsed lists, or the user loses blocking until the next download.
     */
    fun readSegment(file: File): Snapshot? = readInternal(file, null)

    private fun readInternal(file: File, appStamp: Long?): Snapshot? {
        if (!file.isFile) return null
        return runCatching {
            RandomAccessFile(file, "r").use { handle ->
                val source = Source(handle.channel)
                require(source.int() == VERSION) { "version" }
                val stored = source.long()
                require(appStamp == null || stored == appStamp) { "stamp" }
                val ids = ArrayList<String>()
                repeat(source.count()) { ids.add(source.str()) }
                val ads = source.domainSet()
                val trackers = source.domainSet()
                val adRules = source.rules()
                val trackerRules = source.rules()
                val cosmetic = source.cosmetic()
                Snapshot(ids, ads, trackers, adRules, trackerRules, cosmetic)
            }
        }.getOrNull()
    }

    /** Count, blob, blocks: one copy out and one copy back in, no per-host work on either side. */
    private fun writeDomainSet(out: DataOutputStream, set: DomainSet) {
        out.writeInt(set.size)
        out.writeInt(set.data.size)
        out.write(set.data)
        out.writeInt(set.blocks.size)
        for (block in set.blocks) out.writeInt(block)
    }

    private fun writeStrings(out: DataOutputStream, values: Collection<String>) {
        out.writeInt(values.size)
        for (value in values) out.str(value)
    }

    /**
     * The URL rules as the parser left them: flags, type mask, the party test, the regex source and the page
     * filters. Storing the line text again would mean parsing it again on every start, which is the one cost
     * this file exists to remove.
     */
    private fun writeRules(out: DataOutputStream, rules: NetworkRules) {
        out.writeInt(rules.size)
        rules.forEachRule { rule ->
            var flags = 0
            if (rule.exception) flags = flags or EXCEPTION
            if (rule.important) flags = flags or IMPORTANT
            if (rule.matchCase) flags = flags or MATCH_CASE
            out.writeInt(flags)
            out.writeInt(rule.types)
            out.writeInt(when (rule.thirdParty) { null -> -1; true -> 1; false -> 0 })
            out.str(rule.domain ?: "")
            out.str(rule.token ?: "")
            out.writeInt(rule.anchor)
            out.str(rule.source)
            writeStrings(out, rule.includedPages)
            writeStrings(out, rule.excludedPages)
        }
    }

    private fun DataOutputStream.str(value: String) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        writeInt(bytes.size)
        write(bytes)
    }

    /**
     * Domains sorted, one offset range into one payload blob each, the selectors still as bytes. The same
     * grouping the parsed index has, only without an object per rule.
     */
    private fun writeCosmetic(out: DataOutputStream, rules: CosmeticRules) {
        val domains = DomainSet.Builder()
        val payload = SizedBuffer()
        val offsets = IntArrayList()
        out.writeInt(rules.size)
        rules.forEachDomain { domain ->
            val entries = rules.entries(domain) ?: return@forEachDomain
            // Domains arrive sorted, so the domain set can be built while the payload is appended.
            domains.add(domain)
            offsets.add(payload.size)
            for (entry in entries) {
                payload.write(if (entry.exception) 1 else 0)
                val selector = entry.selector.toByteArray(Charsets.UTF_8)
                payload.writeInt(selector.size)
                payload.write(selector)
            }
        }
        offsets.add(payload.size)
        // One offset per domain: a domain the builder dropped would shift every offset behind it and make
        // the whole section unreadable on the next start, so a set that does not match is not written.
        require(domains.size == offsets.size - 1) { "cosmetic domains" }
        writeDomainSet(out, domains.build())
        out.writeInt(offsets.size)
        for (index in 0 until offsets.size) out.writeInt(offsets[index])
        out.writeInt(payload.size)
        out.write(payload.toByteArray())
    }

    /** A growing byte buffer without the per-write calls of [java.io.ByteArrayOutputStream]. */
    private class SizedBuffer {
        private var data = ByteArray(1 shl 16)
        var size = 0
            private set

        fun write(value: Int) {
            ensure(1)
            data[size++] = value.toByte()
        }

        fun writeInt(value: Int) {
            ensure(4)
            data[size++] = (value ushr 24).toByte()
            data[size++] = (value ushr 16).toByte()
            data[size++] = (value ushr 8).toByte()
            data[size++] = value.toByte()
        }

        fun write(bytes: ByteArray) {
            ensure(bytes.size)
            System.arraycopy(bytes, 0, data, size, bytes.size)
            size += bytes.size
        }

        fun toByteArray(): ByteArray = data.copyOf(size)

        private fun ensure(extra: Int) {
            if (size + extra <= data.size) return
            data = data.copyOf(maxOf(size + extra, data.size + data.size / 2))
        }
    }

    private class IntArrayList {
        private var data = IntArray(64)
        var size = 0
            private set

        fun add(value: Int) {
            if (size == data.size) data = data.copyOf(data.size * 2)
            data[size++] = value
        }

        operator fun get(index: Int): Int = data[index]
    }

    /**
     * Reads straight out of the file: each section becomes exactly the array it needs, so nothing is copied
     * twice and no stream buffers the 5 MB in between. A damaged file makes the index go out of bounds,
     * which [readInternal] turns into null.
     */
    private class Source(private val channel: FileChannel) {
        private val scalar = ByteBuffer.allocate(8)

        fun int(): Int {
            scalar.clear()
            scalar.limit(4)
            readFully(scalar)
            scalar.flip()
            return scalar.int
        }

        fun long(): Long {
            scalar.clear()
            scalar.limit(8)
            readFully(scalar)
            scalar.flip()
            return scalar.long
        }

        /** A count of following entries, bounded so a corrupt file cannot ask for a huge allocation. */
        fun count(): Int {
            val value = int()
            require(value in 0..MAX_COUNT) { "damaged" }
            return value
        }

        /** A byte length: much larger bound than a count, still bounded. */
        fun length(): Int {
            val value = int()
            require(value in 0..MAX_BYTES) { "damaged" }
            return value
        }

        fun str(): String {
            val length = length()
            if (length == 0) return ""
            val bytes = bytes(length)
            return String(bytes, Charsets.UTF_8)
        }

        fun strings(): List<String> {
            val count = count()
            if (count == 0) return emptyList()
            val list = ArrayList<String>(count)
            repeat(count) { list.add(str()) }
            return list
        }

        /** Reads the URL rules back as rules: nothing here runs the parser over list text. */
        fun rules(): NetworkRules {
            val count = count()
            if (count == 0) return NetworkRules.Empty
            val rules = ArrayList<NetworkRule>(count)
            repeat(count) {
                val flags = int()
                val types = int()
                require(types in 1..ALL_TYPES) { "types" }
                val thirdParty = when (int()) { 1 -> true; 0 -> false; else -> null }
                val domain = str().takeIf { it.isNotEmpty() }
                val token = str().takeIf { it.isNotEmpty() }
                val anchor = int()
                require(anchor in 0..2) { "anchor" }
                val source = str()
                val included = strings()
                val excluded = strings()
                rules.add(
                    NetworkRule(domain, flags and EXCEPTION != 0, flags and IMPORTANT != 0, token, source, anchor,
                        flags and MATCH_CASE != 0, types, thirdParty, included, excluded),
                )
            }
            return NetworkRules(rules)
        }

        fun domainSet(): DomainSet {
            val count = count()
            val data = bytes(length())
            val blocks = ints(count())
            if (count == 0) return DomainSet.Empty
            return DomainSet.of(data, blocks, count)
        }

        fun cosmetic(): CosmeticRules {
            val selectors = count()
            if (selectors == 0) return CosmeticIndex.Empty
            val domains = domainSet()
            val offsets = ints(count())
            val payload = bytes(length())
            require(CosmeticStore.isValid(domains, offsets, payload)) { "damaged" }
            return CosmeticStore(domains, offsets, payload, selectors)
        }

        fun ints(count: Int): IntArray {
            val bytes = bytes(count * 4)
            val view = ByteBuffer.wrap(bytes)
            return IntArray(count) { view.int }
        }

        fun bytes(length: Int): ByteArray {
            require(length in 0..MAX_BYTES) { "damaged" }
            if (length == 0) return ByteArray(0)
            val array = ByteArray(length)
            readFully(ByteBuffer.wrap(array))
            return array
        }

        private fun readFully(target: ByteBuffer) {
            while (target.hasRemaining()) {
                if (channel.read(target) < 0) throw IllegalStateException("damaged")
            }
        }

        private companion object {
            const val MAX_BYTES = 64 shl 20
        }
    }
}
