package app.eddy.browser.privacy

/**
 * Element-hiding selectors, grouped by the domain they were written for.
 *
 * Two forms implement this: [CosmeticIndex] builds maps while the lists are parsed and is what a merge of
 * several lists needs, [CosmeticStore] reads the same grouping back from the compiled file and decodes a
 * domain only when a page from it is opened.
 *
 * Lookups walk the host's parent domains the same way the domain blocker does, so a rule for `golem.de`
 * also applies to `www.golem.de`. Exceptions (`#@#`) are subtracted along the same chain, which is how
 * the lists un-hide a slot a broader rule covers.
 */
internal abstract class CosmeticRules {

    /** One stored line: the selector and whether it hides or un-hides. */
    data class Entry(val selector: String, val exception: Boolean)

    /** Number of hiding selectors, for diagnostics only: exceptions do not count. */
    abstract val size: Int

    /** Calls [action] for every domain that has entries, in sorted order: the merge of two sets needs that. */
    abstract fun forEachDomain(action: (String) -> Unit)

    /** Entries written for exactly [domain], or null when it has none. */
    abstract fun entries(domain: String): List<Entry>?

    /** Selectors for [host] as one CSS text, or null when nothing applies. */
    fun css(host: String): String? = build(host, has = false)

    /**
     * The same for `:has()` selectors only. They get their own style node: a WebView that does not know
     * `:has()` throws away the whole selector list it appears in, which would take the plain rules with it.
     */
    fun cssHas(host: String): String? = build(host, has = true)

    private fun build(host: String, has: Boolean): String? {
        if (host.isEmpty() || size == 0) return null
        // Two passes on purpose: an exception on a parent domain also un-hides a selector a child adds.
        val excepted = HashSet<String>()
        forEachParentDomain(host) { domain -> entries(domain)?.forEach { if (it.exception) excepted.add(it.selector) } }
        val selected = LinkedHashSet<String>()
        forEachParentDomain(host) { domain ->
            entries(domain)?.forEach { entry ->
                // ":has(" is looked for as a substring, so a selector that carries that text inside an
                // attribute value lands in the ":has()" node although it is a plain one. Parsing CSS to place
                // it correctly would cost more than the single selector it moves.
                if (!entry.exception && entry.selector !in excepted && entry.selector.contains(HAS) == has) {
                    selected.add(entry.selector)
                }
            }
        }
        return selected.takeIf { it.isNotEmpty() }?.joinToString("\n") { it + HIDE }
    }

    companion object {
        private const val HAS = ":has("
        private const val HIDE = "{display:none!important}"
    }
}
