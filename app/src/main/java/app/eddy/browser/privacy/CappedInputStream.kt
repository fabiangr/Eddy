package app.eddy.browser.privacy

import java.io.FilterInputStream
import java.io.InputStream

/**
 * Counts the bytes that come out of the stream and fails once [maxBytes] are passed.
 *
 * A list is capped on what it unpacks to, not on what it declares: a source that is broken or no longer the
 * one the user subscribed to can hand out data without end, and every domain Eddy keeps is held for the whole
 * session. Counting here means the cap holds even for a body that never sends a line break, before a caller
 * can buffer it.
 */
internal class CappedInputStream(source: InputStream, private val maxBytes: Long) : FilterInputStream(source) {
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
