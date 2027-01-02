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
 * the same lists, so the result is stored here: front-coded domain sets, the network rules as one payload
 * with an offset table and their index beside it, and the element hiding grouped by domain.
 *
 * The same layout is written once per list as well (`<id>.v3.seg`). A list update then parses only the list
 * that changed and merges the segments, instead of turning all 9 MB of list text into rules again.
 *
 * The file is only a cache. Anything unexpected - wrong version, different app build, truncated file - makes
 * [read] return null and the caller builds the rule set again.
 */
internal object CompiledRules {

    private const val VERSION = 3

    /** Larger than any real list: a corrupt counter must not make us allocate gigabytes. */
    private const val MAX_COUNT = 2_000_000

    /** A temporary file older than this belongs to a write that was killed, not to one that is running. */
    private const val STALE_TEMP_MS = 60L * 60 * 1000

    /**
     * Last bytes of every file this format writes: what tells a complete file from one that was cut off.
     * [read] demands them and [isReadable] reads them instead of the whole file, so "complete" means the
     * same thing in both places.
     */
    private const val END = 0x436F6D70696C6564L
    private const val END_SIZE = 8L
    private const val HEADER_SIZE = 12L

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

    /**
     * Writes [file] atomically. [appStamp] ties the file to the installed build: the bundled lists live in
     * the APK, so a new version may ship different ones without touching the downloaded lists.
     */
    fun write(file: File, appStamp: Long, set: RuleSet) {
        // Its own temp file and an atomic replace: two rule sets can be compiled at the same time (a
        // reload and a list update), and neither may delete the other's finished file.
        val tmp = File.createTempFile(file.name, ".tmp", file.parentFile)
        try {
            DataOutputStream(BufferedOutputStream(tmp.outputStream(), 1 shl 16)).use { out ->
                out.writeInt(VERSION)
                out.writeLong(appStamp)
                out.writeInt(set.listIds.size)
                for (id in set.listIds.sorted()) out.str(id)
                writeDomainSet(out, set.ads)
                writeDomainSet(out, set.trackers)
                writeRules(out, set.adRules)
                writeRules(out, set.trackerRules)
                writeCosmetic(out, set.cosmetic)
                out.writeLong(END)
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
    fun read(file: File, appStamp: Long, listIds: List<String>): RuleSet? {
        val set = readInternal(file, appStamp) ?: return null
        return set.takeIf { it.listIds == listIds.sorted() }
    }

    /**
     * Reads a per-list segment. The build stamp is stored but not required: a new APK must not throw away
     * the parsed lists, or the user loses blocking until the next download.
     */
    fun readSegment(file: File): RuleSet? = readInternal(file, null)

    /**
     * True when [file] is a file of this format that ends where it says it ends: the version it starts with
     * and [END] it closes with, two reads instead of the whole file. The caller asks this before it sends an
     * ETag - a segment that does not read has to be downloaded again instead of answered with 304.
     */
    fun isReadable(file: File): Boolean {
        if (!file.isFile || file.length() < HEADER_SIZE + END_SIZE) return false
        return runCatching {
            RandomAccessFile(file, "r").use { handle ->
                val source = Source(handle.channel)
                source.int() == VERSION && run {
                    handle.seek(handle.length() - END_SIZE)
                    source.long() == END
                }
            }
        }.getOrDefault(false)
    }

    private fun readInternal(file: File, appStamp: Long?): RuleSet? {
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
                // The last section ends where the write ended: a file cut off in its payload is refused
                // here, not answered with a rule set that is missing its tail.
                require(source.long() == END) { "end" }
                RuleSet(ids, ads, trackers, adRules, trackerRules, cosmetic)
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

    /**
     * The URL rules as one payload plus the index into it. The index is written as well: reading it back is
     * what keeps a start from decoding 14 600 rules that no request will ever ask for.
     */
    private fun writeRules(out: DataOutputStream, rules: NetworkRules) {
        rules.payload.writeTo(out)
        writeIndex(out, rules.byDomain)
        writeIndex(out, rules.byToken)
        out.writeInt(rules.untokened.size)
        for (position in rules.untokened) out.writeInt(position)
    }

    private fun writeIndex(out: DataOutputStream, index: Map<String, IntArray>) {
        out.writeInt(index.size)
        for ((key, positions) in index) {
            out.str(key)
            out.writeInt(positions.size)
            for (position in positions) out.writeInt(position)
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

        /** The mirror of [writeDomainSet]: count, blob, blocks. */
        fun domainSet(): DomainSet {
            // All three fields are read even when there are no hosts: the next section starts right after.
            val count = count()
            val data = bytes(length())
            val blocks = ints(count())
            return DomainSet.of(data, blocks, count)
        }

        /** Reads the URL rules back as payload plus index; no rule object is built here. */
        fun rules(): NetworkRules {
            // An empty set is written like any other, so it is read like any other: the next rule set
            // follows right behind it.
            val count = count()
            val payload = bytes(length())
            val offsets = ints(count + 1)
            require(offsets[count] == payload.size) { "rules" }
            // A rule is decoded only when a request reaches it, so the damage a broken file can cause is
            // caught here: the offsets have to climb, and the last one closes the payload.
            for (index in 0 until count) require(offsets[index] <= offsets[index + 1]) { "rules" }
            val byDomain = index()
            val byToken = index()
            val untokened = ints(count())
            if (count == 0) return NetworkRules.Empty
            return NetworkRules(RulePayload(payload, offsets), byDomain, byToken, untokened)
        }

        /** One index: a key and the positions of the rules filed under it. */
        private fun index(): Map<String, IntArray> {
            val entries = count()
            if (entries == 0) return emptyMap()
            val map = HashMap<String, IntArray>(entries * 2)
            repeat(entries) {
                val key = str()
                map[key] = ints(count())
            }
            return map
        }

        fun cosmetic(): CosmeticRules {
            val selectors = count()
            val domains = domainSet()
            val offsets = ints(count())
            val payload = bytes(length())
            if (selectors == 0) return CosmeticIndex.Empty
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
            // The length comes out of the file, and what the file has left is the only bound that matters:
            // without this check a corrupt int allocates up to MAX_BYTES before the read fails.
            require(length.toLong() <= channel.size() - channel.position()) { "damaged" }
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

/**
 * One rule set: the merged parse of the lists, or the parse of a single list when a segment is written.
 *
 * [listIds] names the lists it was built from. Their order does not matter: [CompiledRules.write] stores them
 * sorted, and [CompiledRules.read] compares them with the sorted ids of the lists that are switched on. A set
 * that has not been filed yet carries an empty list: the parse does not decide the identity, the caller does.
 */
internal class RuleSet(
    val listIds: List<String>,
    val ads: DomainSet,
    val trackers: DomainSet,
    val adRules: NetworkRules,
    val trackerRules: NetworkRules,
    val cosmetic: CosmeticRules,
) {
    /**
     * Rules of every kind, which is what the list screen reports for a list. Counting only the domains would
     * call a list with nothing but URL or element-hiding rules empty.
     */
    val ruleCount: Int get() = ads.size + trackers.size + adRules.size + trackerRules.size + cosmetic.size

    /**
     * The same rules, filed under [ids]: a segment is one list, the merged set is every enabled list. The parse
     * does not decide the identity of a set, so it is set here and nowhere else.
     */
    fun withIds(ids: List<String>): RuleSet =
        if (listIds == ids) this else RuleSet(ids, ads, trackers, adRules, trackerRules, cosmetic)

    companion object {
        val Empty = RuleSet(emptyList(), DomainSet.Empty, DomainSet.Empty, NetworkRules.Empty, NetworkRules.Empty,
            CosmeticIndex.Empty)
    }
}
