package diw.server

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import kotlin.system.exitProcess

/** A key's lines in a rewritten settings file: the user's comments above its description, then its setting lines. */
class KeyLines(val notes: List<String>, val settings: List<String>)

/**
 * Brings a settings file written for an earlier version into this version's template layout (DESIGN 5.5), so an
 * upgrade never means filling in a fresh template again:
 * - every value stays as written (quotes included) under its key's current description; lower-case and `export`
 *   lines become `DIW_<KEY>=value`, and a key in [ConfigKeys.renamed] moves to its new name;
 * - settings the file did not mention appear commented out with their descriptions, as in the template;
 * - the user's own comments stay above the key they precede, wherever they were written around its description;
 *   the template's own lines (header, group headings, descriptions) are replaced by this version's: a line equal to
 *   one of this version's descriptions always, and in a file already in the template's layout also the header and
 *   the line most like the key's description when its wording changed since (an unsure match stays as a comment);
 * - commented-out values other than the template's are kept as commented lines;
 * - lines this version does not read are commented out under [ConfigKeys.KEPT_TITLE] at the end.
 * Rewriting a rewritten file changes nothing, so the start can run it every time.
 */
object ConfigUpgrade {
    class Result(
        val text: String,
        /** The text differs from the file's (line ends and a byte order mark count). */
        val changed: Boolean,
        /** Keys the old file did not mention at all, now commented out with their descriptions. */
        val added: List<String>,
        /** Old name to new name, for the keys the file used under an old name. */
        val renamed: Map<String, String>,
        /** Active lines this version does not read (their key, or the line number when not KEY=value), now commented out. */
        val unknown: List<String>,
        /** The settings the rewritten file sets, as the server reads them. */
        val values: Map<String, String>,
    )

    /** What the start did with the settings file, for the log. */
    class Notice(val warning: Boolean, val message: String)

    private val COMMENTED = Regex("^(?:export\\s+)?DIW_([A-Z0-9_]+)\\s*=(.*)$")
    private val GROUP = Regex("^#\\s*---.*---$")
    private val WORD = Regex("[\\p{L}\\p{N}_]+")

    /** A key's description line as the template writes it. */
    fun description(k: ConfigKey): String =
        "# ${k.help}" + (k.default?.let { " Default: $it." } ?: "") + (if (k.secret) " Secret." else "")

    private fun words(line: String) = WORD.findAll(line.lowercase()).map { it.value }.toSet()

    /** Share of words two lines have in common (Jaccard), to find a description whose wording changed. */
    private fun likeness(a: Set<String>, b: Set<String>): Double =
        if (a.isEmpty() || b.isEmpty()) 0.0 else a.intersect(b).size.toDouble() / a.union(b).size

    fun upgrade(old: String, renamed: Map<String, String> = ConfigKeys.renamed): Result {
        val input = old.removePrefix("\uFEFF").replace("\r\n", "\n").replace('\r', '\n')
        val lines = input.removeSuffix("\n").split('\n')
        fun plain(raw: String) = (if (raw.startsWith("DIW_", ignoreCase = true)) raw.substring(4) else raw).lowercase()
        fun known(raw: String): String? = plain(raw).let { renamed[it] ?: it }.takeIf { it in ConfigKeys.names }

        val layout = lines.firstOrNull { it.isNotBlank() }?.trim()?.startsWith("# ${ConfigKeys.TITLE}") == true
        var i = 0
        if (layout) {
            // The header: the plain comment lines from the title on, up to a blank line, a group heading or any setting
            // (active or commented out), so a file without the blank line after its header loses nothing.
            while (i < lines.size && lines[i].isBlank()) i++
            while (i < lines.size) {
                val line = lines[i].trim()
                if (!line.startsWith("#") || GROUP.matches(line) || COMMENTED.matches(line.removePrefix("#").trim())) break
                i++
            }
        }
        val active = HashMap<String, String>()
        val alternates = HashMap<String, MutableList<String>>()
        val notes = HashMap<String, MutableList<String>>()
        val mentioned = HashSet<String>()
        val renamedSeen = LinkedHashMap<String, String>()
        val unknown = ArrayList<String>()
        val kept = ArrayList<String>()
        val pending = ArrayList<String>()
        val descriptions = ConfigKeys.all.map { description(it) }.toSet()

        fun claim(raw: String, name: String) {
            val own = description(ConfigKeys.get(name)!!)
            if (own !in pending && layout) {
                // The wording changed since the file was written: drop the line most like this version's, if any is.
                val target = words(own)
                pending.withIndex().maxByOrNull { likeness(words(it.value), target) }
                    ?.takeIf { likeness(words(it.value), target) >= 0.5 }?.let { pending.removeAt(it.index) }
            }
            pending.removeAll { it in descriptions }
            if (plain(raw) != name) renamedSeen[plain(raw)] = name
            mentioned += name
            if (pending.isNotEmpty()) notes.getOrPut(name) { ArrayList() } += pending
            pending.clear()
        }
        fun alternate(name: String, value: String) {
            val list = alternates.getOrPut(name) { ArrayList() }
            if (value !in list) list += value
        }
        fun keep(line: String) {
            kept += pending
            pending.clear()
            kept += line
        }

        while (i < lines.size) {
            val number = i + 1
            val line = lines[i++].trim()
            when {
                line.isEmpty() -> {}
                line.startsWith("#") -> {
                    val match = COMMENTED.matchEntire(line.removePrefix("#").trim())
                    val name = match?.let { known(it.groupValues[1]) }
                    when {
                        name != null -> {
                            claim(match.groupValues[1], name)
                            val value = match.groupValues[2].trim()
                            if (value != ConfigKeys.get(name)!!.placeholder) alternate(name, value)
                        }
                        // A commented-out key this version does not have: kept with what was written above it.
                        match != null -> keep(line)
                        GROUP.matches(line) -> {}
                        else -> pending += line
                    }
                }
                else -> {
                    val body = line.removePrefix("export ").trimStart()
                    val eq = body.indexOf('=')
                    val raw = if (eq > 0) body.substring(0, eq).trim() else ""
                    val name = if (eq > 0) known(raw) else null
                    if (name == null) {
                        unknown += if (eq > 0) raw else "line $number"
                        keep("# $line")
                    } else {
                        claim(raw, name)
                        val value = body.substring(eq + 1).trim()
                        // The last line wins, as when the server reads the file; an earlier different value stays commented.
                        active.put(name, value)?.let { previous -> if (previous != value) alternate(name, previous) }
                    }
                }
            }
        }
        kept += pending

        val text = ConfigKeys.render(kept) { k ->
            val value = active[k.name]
            val settings = alternates[k.name].orEmpty().filter { it != value }.map { "# ${k.env}=$it" } +
                listOfNotNull(value?.let { "${k.env}=$it" })
            KeyLines(notes[k.name].orEmpty(), settings.ifEmpty { listOf("# ${k.env}=${k.placeholder}") })
        }
        return Result(
            text = text,
            changed = text != old,
            added = ConfigKeys.all.map { it.name }.filter { it !in mentioned },
            renamed = renamedSeen,
            unknown = unknown,
            values = ServerConfig.parseFile(text, "rewritten settings"),
        )
    }

    /**
     * Whether the rewritten file sets exactly what [old] sets, as the server reads both. A file the server cannot read
     * (unknown keys) has nothing to compare; its readable lines are checked by the tests.
     */
    fun keepsValues(old: String, result: Result): Boolean =
        runCatching { ServerConfig.parseFile(old, "old settings") }.map { it == result.values }.getOrDefault(true)

    /** One line about what changes, for the log and the command. */
    fun summary(result: Result): String {
        val parts = ArrayList<String>()
        if (result.added.isNotEmpty()) {
            val shown = result.added.take(8).joinToString(", ")
            parts += "${result.added.size} settings it did not mention, now listed commented out ($shown" + (if (result.added.size > 8) ", ...)" else ")")
        }
        if (result.renamed.isNotEmpty()) parts += "renamed " + result.renamed.entries.joinToString(", ") { "${it.key} to ${it.value}" }
        if (result.unknown.isNotEmpty()) parts += "commented out what this version does not read: " + result.unknown.joinToString(", ")
        if (parts.isEmpty()) parts += "layout and descriptions brought up to date"
        return parts.joinToString("; ")
    }

    /**
     * Writes [result] over [file] after copying the old file beside it as `<name>.<time>.bak` (owner and mode kept);
     * returns the copy. The file is written in place, so its owner and mode stay and a file mounted on its own works.
     */
    fun write(file: File, result: Result): File {
        val dir = file.absoluteFile.parentFile
        val stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"))
        var backup = File(dir, "${file.name}.$stamp.bak")
        var n = 1
        while (backup.exists()) backup = File(dir, "${file.name}.$stamp-${n++}.bak")
        Files.copy(file.toPath(), backup.toPath(), StandardCopyOption.COPY_ATTRIBUTES)
        Files.writeString(file.toPath(), result.text, Charsets.UTF_8, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
        return backup
    }

    /**
     * Run before the settings are read: rewrites the settings file named as [ServerConfig.load] finds it when it is
     * from an earlier version, unless config_upgrade is off. A file with settings this version does not read is left
     * for the start to reject, so a typo is never commented out unseen; settings passed as text are only reported.
     */
    fun atStart(env: Map<String, String>): Notice? {
        val text = env["DIW_CONFIG_TEXT"]?.takeIf { it.isNotBlank() }
        val file = if (text != null) null else File(env["DIW_CONFIG"]?.takeIf { it.isNotBlank() } ?: ServerConfig.DEFAULT_FILE)
        if (file != null && !file.isFile) return null
        val result = try {
            upgrade(text ?: file!!.readText(Charsets.UTF_8))
        } catch (e: Exception) {
            return null
        }
        if (!result.changed || result.unknown.isNotEmpty()) return null
        if (!keepsValues(text ?: file!!.readText(Charsets.UTF_8), result)) {
            return Notice(true, "Not rewriting the settings: the new layout would read differently from the old one; please report this")
        }
        val mode = (env[ConfigKeys.get("config_upgrade")!!.env] ?: result.values["config_upgrade"])?.trim()?.lowercase()
        if (mode != null && mode != "auto" && mode != "off") return null
        val summary = summary(result)
        if (file == null) {
            return Notice(false, "DIW_CONFIG_TEXT holds settings from an earlier version ($summary); refresh the secret with " +
                "diw-server config-upgrade - < server.conf > server.new.conf")
        }
        if (mode == "off") return Notice(false, "${file.path} is from an earlier version ($summary); config_upgrade=off leaves it as is")
        val dir = file.absoluteFile.parentFile
        if (!Files.isWritable(file.toPath()) || !Files.isWritable(dir.toPath())) {
            return Notice(true, "${file.path} is from an earlier version ($summary) and cannot be rewritten by this process; " +
                "run diw-server config-upgrade ${file.path} as its owner")
        }
        return try {
            val backup = write(file, result)
            Notice(false, "Rewrote ${file.path} in this version's layout ($summary); the old file is ${backup.name}")
        } catch (e: Exception) {
            Notice(true, "${file.path} is from an earlier version ($summary) and rewriting it failed (${e.message}); " +
                "run diw-server config-upgrade ${file.path} as its owner")
        }
    }

    private const val USAGE = "usage: diw-server config-upgrade [--check | --auto] [<file> | -]"

    /**
     * `diw-server config-upgrade [--check | --auto] [<file> | -]`: rewrites the settings file (default DIW_CONFIG or
     * /etc/diw-server/server.conf) and keeps the old one as a .bak copy; `-` reads standard input and writes the result
     * to standard output (for settings kept in a platform secret); `--check` only reports and exits 1 when the file is
     * out of date; `--auto` does what the start does and never fails (systemd's ExecStartPre).
     */
    fun command(args: List<String>) {
        var check = false
        var auto = false
        var path: String? = null
        for (arg in args) when {
            arg == "--check" -> check = true
            arg == "--auto" -> auto = true
            path == null && (arg == "-" || !arg.startsWith("-")) -> path = arg
            else -> fail(USAGE)
        }
        if (check && auto) fail(USAGE)
        if (auto) {
            val env = if (path == null) System.getenv() else System.getenv() - "DIW_CONFIG_TEXT" + ("DIW_CONFIG" to path)
            atStart(env)?.let { System.err.println("diw-server: ${it.message}") }
            return
        }
        if (path == "-") {
            val result = upgrade(System.`in`.readBytes().toString(Charsets.UTF_8))
            System.err.println(if (result.changed) "diw-server: ${summary(result)}" else "diw-server: already in this version's layout")
            if (check) exitProcess(if (result.changed) 1 else 0)
            print(result.text)
            return
        }
        val file = File(path ?: System.getenv("DIW_CONFIG")?.takeIf { it.isNotBlank() } ?: ServerConfig.DEFAULT_FILE)
        if (!file.isFile) fail("settings file not found: ${file.path}")
        val result = upgrade(file.readText(Charsets.UTF_8))
        if (!result.changed) {
            println("${file.path} is already in this version's layout")
            return
        }
        if (check) {
            println("${file.path} is from an earlier version: ${summary(result)}")
            exitProcess(1)
        }
        if (!keepsValues(file.readText(Charsets.UTF_8), result)) fail("not rewriting ${file.path}: the new layout would read differently from the old one; please report this")
        val backup = try {
            write(file, result)
        } catch (e: Exception) {
            fail("cannot rewrite ${file.path}: ${e.message}")
        }
        println("Rewrote ${file.path}: ${summary(result)}")
        println("The old file is ${backup.path}; compare them with diff before deleting it.")
    }
}
