package diw.server

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A settings file from an earlier version keeps its values and comments and gains the settings added since. */
class ConfigUpgradeTest {
    private val root = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "settings.gradle.kts").isFile }

    /** The current template as an earlier version would have written it: without the OpenID4VP mailbox group. */
    private fun olderTemplate(): String {
        val lines = ConfigKeys.template().lines().toMutableList()
        val start = lines.indexOfFirst { it.startsWith("# --- OpenID4VP mailbox") }
        var end = start + 1
        while (end < lines.size && lines[end].isNotBlank()) end++
        // The blank line before the heading goes too.
        repeat(end - start + 1) { lines.removeAt(start - 1) }
        return lines.joinToString("\n")
            .replace("DIW_PUBLIC_URL=https://diw.example.org", "DIW_PUBLIC_URL=https://diw.test.example")
            .replace("# DIW_RELAY_MAX_ROOMS=64", "DIW_RELAY_MAX_ROOMS=10")
            .replace("# DIW_FEATURES=relay", "DIW_FEATURES=relay,bonds-age")
            .replace("# Rooms at once.", "# Raised for the launch week.\n# Rooms at once.")
    }

    private fun assertStable(result: ConfigUpgrade.Result) {
        val again = ConfigUpgrade.upgrade(result.text)
        assertFalse(again.changed, "a rewritten file changes again:\n" + result.text)
        assertEquals(result.values, again.values)
    }

    @Test
    fun theTemplateIsAlreadyCurrent() {
        val result = ConfigUpgrade.upgrade(ConfigKeys.template())
        assertFalse(result.changed)
        assertEquals(ConfigKeys.template(), result.text)
        assertTrue(result.added.isEmpty() && result.renamed.isEmpty() && result.unknown.isEmpty())
    }

    @Test
    fun anOlderTemplateKeepsValuesAndCommentsAndGainsNewSettings() {
        val old = olderTemplate()
        val result = ConfigUpgrade.upgrade(old)
        assertTrue(result.changed)
        assertEquals(ServerConfig.parseFile(old, "old"), result.values)
        val mailbox = ConfigKeys.all.map { it.name }.filter { it.startsWith("oid4vp_") }
        assertEquals(mailbox, result.added)
        mailbox.forEach { assertTrue("# ${ConfigKeys.get(it)!!.env}=" in result.text, "$it is not listed") }
        // The user's comment stays right above the description of the key it was written for.
        assertTrue("# Raised for the launch week.\n# Rooms at once. Default: 64.\nDIW_RELAY_MAX_ROOMS=10\n" in result.text, result.text)
        // Apart from the values set and the user's comment, the result is the current template.
        val expected = ConfigKeys.template()
            .replace("DIW_PUBLIC_URL=https://diw.example.org", "DIW_PUBLIC_URL=https://diw.test.example")
            .replace("# DIW_RELAY_MAX_ROOMS=64", "DIW_RELAY_MAX_ROOMS=10")
            .replace("# DIW_FEATURES=relay", "DIW_FEATURES=relay,bonds-age")
            .replace("# Rooms at once.", "# Raised for the launch week.\n# Rooms at once.")
        assertEquals(expected, result.text)
        assertStable(result)
    }

    @Test
    fun commentsAroundADescriptionStayAndAChangedDescriptionIsReplaced() {
        val relay = ConfigKeys.get("relay_max_mb")!!
        val oprf = ConfigKeys.get("oprf_key_id")!!
        val old = ConfigKeys.template()
            // A note between the description and the value.
            .replace("${ConfigUpgrade.description(relay)}\n# DIW_RELAY_MAX_MB=256\n", "${ConfigUpgrade.description(relay)}\n# Kept small for the 1 GB host.\nDIW_RELAY_MAX_MB=100\n")
            // A description an earlier version worded differently.
            .replace(ConfigUpgrade.description(oprf), "# Id published with the public key. Default: 1.")
        val result = ConfigUpgrade.upgrade(old)
        assertTrue("# Kept small for the 1 GB host.\n${ConfigUpgrade.description(relay)}\nDIW_RELAY_MAX_MB=100\n" in result.text, result.text)
        assertEquals(1, Regex(Regex.escape(ConfigUpgrade.description(relay))).findAll(result.text).count())
        assertTrue("Id published with the public key. Default: 1." !in result.text, "the old description stays beside the new one")
        assertStable(result)
    }

    @Test
    fun theTemplateBeforeThisVersionGainsOnlyTheNewSetting() {
        // The layout the server wrote before config_upgrade existed: no upgrade lines in the header, no config_upgrade.
        val key = ConfigKeys.get("config_upgrade")!!
        val old = ConfigKeys.template().lines().filterNot {
            it.startsWith("# After a server upgrade") || it.startsWith("# file in this layout") || it == ConfigUpgrade.description(key) || it.startsWith("# ${key.env}=")
        }.joinToString("\n").replace("# DIW_OPRF_KEY=\n", "DIW_OPRF_KEY=placeholder-secret\n")
        val result = ConfigUpgrade.upgrade(old)
        assertEquals(listOf("config_upgrade"), result.added)
        assertEquals(ConfigKeys.template().replace("# DIW_OPRF_KEY=\n", "DIW_OPRF_KEY=placeholder-secret\n"), result.text)
        assertStable(result)
    }

    @Test
    fun aHeaderWithoutABlankLineAfterItLosesNoSetting() {
        // The header runs straight into settings, with or without a group heading in between.
        val template = ConfigKeys.template()
        val headerEnd = template.indexOf("\n\n")
        val noBlank = template.removeRange(headerEnd, headerEnd + 1)
        val noHeading = template.replaceFirst("\n\n# --- General ---\n", "\n")
            .replace("DIW_PUBLIC_URL=https://diw.example.org", "DIW_PUBLIC_URL=https://diw.test.example")
        val direct = template.substring(0, headerEnd) + "\nDIW_PUBLIC_URL=https://diw.test.example\nDIW_FEATURES=relay,bonds-age\n"
        for (old in listOf(noBlank, noHeading, direct)) {
            val result = ConfigUpgrade.upgrade(old)
            assertEquals(ServerConfig.parseFile(old, "old"), result.values, old)
            assertTrue(ConfigUpgrade.keepsValues(old, result))
            assertStable(result)
        }
    }

    @Test
    fun handWrittenExamplesKeepEveryValueAndComment() {
        val examples = File(root, "deploy/examples").listFiles { f -> f.name.endsWith(".conf") }.orEmpty()
        assertTrue(examples.isNotEmpty())
        for (file in examples) {
            val text = file.readText()
            val result = ConfigUpgrade.upgrade(text)
            assertEquals(ServerConfig.parseFile(text, file.name), result.values, file.name)
            text.lines().map { it.trim() }.filter { it.startsWith("#") }.forEach {
                assertTrue(it in result.text, "${file.name}: comment lost: $it")
            }
            assertStable(result)
        }
    }

    @Test
    fun valuesAreKeptAsWrittenAndCommentedValuesSurvive() {
        val old = """
            # Our server
            public_url=https://diw.test.example
            export DIW_VERIFIER_NAME='查驗 站'
            relay_max_mb=32
            DIW_RELAY_PER_ADDRESS=4
            DIW_RELAY_PER_ADDRESS=6
            # Turned off until the key is renewed.
            # DIW_OPRF_KEY=0123
        """.trimIndent() + "\r\n"
        val result = ConfigUpgrade.upgrade(old)
        assertTrue("DIW_VERIFIER_NAME='查驗 站'\n" in result.text)
        assertEquals("查驗 站", result.values["verifier_name"])
        assertEquals("32", result.values["relay_max_mb"])
        assertEquals("6", result.values["relay_per_address"])
        assertTrue("# DIW_RELAY_PER_ADDRESS=4\nDIW_RELAY_PER_ADDRESS=6\n" in result.text, "the overridden value is lost")
        assertTrue("# Turned off until the key is renewed.\n" in result.text)
        assertTrue("# DIW_OPRF_KEY=0123\n" in result.text, "a commented-out secret is lost")
        assertTrue("# Our server\n" in result.text)
        assertTrue("oprf_key" !in result.values)
        assertTrue("oprf_key" !in result.added && "public_url" !in result.added)
        assertStable(result)
    }

    @Test
    fun renamedKeysMoveAndUnknownOnesAreCommentedOut() {
        val renamed = mapOf("relay_rooms" to "relay_max_rooms")
        val old = "DIW_PUBLIC_URL=https://diw.test.example\n# Old name\nDIW_RELAY_ROOMS=5\n# Our own note\nDIW_TYPO_KEY=1\nnot a setting\n"
        val result = ConfigUpgrade.upgrade(old, renamed)
        assertEquals("5", result.values["relay_max_rooms"])
        assertEquals(mapOf("relay_rooms" to "relay_max_rooms"), result.renamed)
        assertEquals(listOf("DIW_TYPO_KEY", "line 6"), result.unknown)
        assertTrue("# --- ${ConfigKeys.KEPT_TITLE} ---\n# Our own note\n# DIW_TYPO_KEY=1\n# not a setting\n" in result.text, result.text)
        assertEquals(mapOf("relay_max_rooms" to "5"), ServerConfig.parseFile("DIW_RELAY_ROOMS=5", "test", renamed))
        val again = ConfigUpgrade.upgrade(result.text, renamed)
        assertFalse(again.changed)
        assertTrue(again.unknown.isEmpty())
    }

    @Test
    fun theStartRewritesAnOlderFileAndKeepsACopy() {
        val dir = Files.createTempDirectory("diw-conf").toFile()
        val file = File(dir, "server.conf")
        val old = olderTemplate()
        file.writeText(old)
        val posix = runCatching { Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------")) }.isSuccess
        val env = mapOf("DIW_CONFIG" to file.path)

        val notice = assertNotNull(ConfigUpgrade.atStart(env))
        assertFalse(notice.warning, notice.message)
        assertEquals(ConfigUpgrade.upgrade(old).text, file.readText())
        val backups = dir.listFiles { f -> f.name.endsWith(".bak") }.orEmpty()
        assertEquals(1, backups.size)
        assertEquals(old, backups[0].readText())
        if (posix) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.toPath())))
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(backups[0].toPath())))
        }
        // The server reads the rewritten file as it read the old one.
        assertEquals(ServerConfig.load(mapOf("DIW_CONFIG_TEXT" to old)).settingsDigest(), ServerConfig.load(env).settingsDigest())
        // Nothing more to do on the next start.
        assertNull(ConfigUpgrade.atStart(env))
        assertEquals(1, dir.listFiles { f -> f.name.endsWith(".bak") }.orEmpty().size)
    }

    @Test
    fun theStartLeavesFilesItMustNotRewrite() {
        val dir = Files.createTempDirectory("diw-conf").toFile()
        val file = File(dir, "server.conf")
        val old = olderTemplate()

        // config_upgrade=off, in the file or the environment.
        file.writeText(old + "\nDIW_CONFIG_UPGRADE=off\n")
        assertNotNull(ConfigUpgrade.atStart(mapOf("DIW_CONFIG" to file.path)))
        assertEquals(old + "\nDIW_CONFIG_UPGRADE=off\n", file.readText())
        file.writeText(old)
        assertNotNull(ConfigUpgrade.atStart(mapOf("DIW_CONFIG" to file.path, "DIW_CONFIG_UPGRADE" to "off")))
        assertEquals(old, file.readText())

        // A setting this version does not read: the start rejects the file instead.
        file.writeText(old + "\nDIW_RELAY_MAX_ROMS=10\n")
        assertNull(ConfigUpgrade.atStart(mapOf("DIW_CONFIG" to file.path)))
        assertEquals(old + "\nDIW_RELAY_MAX_ROMS=10\n", file.readText())

        // Settings passed as text are only reported.
        val text = assertNotNull(ConfigUpgrade.atStart(mapOf("DIW_CONFIG_TEXT" to old)))
        assertTrue("config-upgrade -" in text.message)
        assertEquals(0, dir.listFiles { f -> f.name.endsWith(".bak") }.orEmpty().size)
    }
}
