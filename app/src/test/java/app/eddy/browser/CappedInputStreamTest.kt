package app.eddy.browser

import app.eddy.browser.privacy.CappedInputStream
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/** The cap a downloaded list runs into: what the stream hands out, not what the server declares. */
class CappedInputStreamTest {
    @Test fun stopsAtTheCapWithoutWaitingForALineBreak() {
        val body = SingleLine(8 * 1024 * 1024)
        val capped = CappedInputStream(body, 64 * 1024)
        val buffer = ByteArray(8 * 1024)
        assertThrows(IllegalStateException::class.java) {
            while (capped.read(buffer) >= 0) Unit
        }
        // The cap is enforced while reading, so only a buffer worth of bytes was ever held.
        assertTrue("served ${body.served}", body.served < 1024 * 1024)
    }

    @Test fun theCapCountsDecompressedBytes() {
        // A small gzip body that unpacks to 4 MB: its declared length says nothing about the real size.
        val gz = ByteArrayOutputStream().also { bytes ->
            GZIPOutputStream(bytes).use { out ->
                repeat(256) { out.write(ByteArray(16 * 1024) { 'a'.code.toByte() }) }
            }
        }.toByteArray()
        val capped = CappedInputStream(GZIPInputStream(ByteArrayInputStream(gz)), 256L * 1024)
        val buffer = ByteArray(8 * 1024)
        assertThrows(IllegalStateException::class.java) {
            while (capped.read(buffer) >= 0) Unit
        }
    }

    /** Ends only when its budget runs out and never sends a line break, so the whole body is one line. */
    private class SingleLine(private val total: Int) : InputStream() {
        var served = 0

        override fun read(): Int = if (served < total) { served++; 'a'.code } else -1

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = minOf(len, total - served)
            if (n <= 0) return -1
            b.fill('a'.code.toByte(), off, off + n)
            served += n
            return n
        }
    }
}
