package diw.server

import diw.wallet.core.i18n.CoreStrings
import diw.wallet.core.i18n.ct
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class VerifierTextTest {
    private val placeholder = Regex("%\\d\\\$[sd]")

    private fun server() = Server(
        ServerConfig(publicUrl = "https://diw.example.org", features = setOf(ServerConfig.FEATURE_VERIFIER), dataDir = Files.createTempDirectory("diw-server-test").toFile()),
        checkStatus = false,
    )

    private fun placeholders(text: String) = placeholder.findAll(text).map { it.value.replace('d', 's') }.toSortedSet()

    @Test
    fun everyLanguageHasEveryMessageWithTheSamePlaceholders() {
        val english = VerifierText.messages("en")
        assertTrue(english.size > 300)
        VerifierText.languages.forEach { language ->
            val messages = VerifierText.messages(language)
            assertEquals(english.keys, messages.keys, language)
            messages.forEach { (key, text) ->
                assertTrue(text.isNotBlank(), "$language $key")
                assertEquals(placeholders(english.getValue(key)), placeholders(text), "$language $key")
            }
        }
        assertEquals(VerifierText.languages.size, VerifierText.languages.map { VerifierText.text(it, "language_self") }.distinct().size)
    }

    @Test
    fun coresMessagesComeFromTheWalletsStringResources() {
        assertEquals(CoreStrings.ZH, VerifierText.coreMessages("zh-TW"), "the wallet's own Chinese text, unescaped alike")
        VerifierText.languages.forEach { language ->
            val messages = VerifierText.coreMessages(language)
            assertTrue(messages.size > CoreStrings.ZH.size * 9 / 10, "$language has ${messages.size}")
            assertTrue((messages.keys - CoreStrings.ZH.keys).isEmpty(), language)
        }
    }

    @Test
    fun everyMessageThePageNamesExists() {
        val messages = VerifierText.messages("en")
        val script = VerifierText.scriptMessages("en").keys
        val named = Regex("""\b(?:T|error)\('([a-z][A-Za-z0-9_]*)'[,)]""").findAll(VerifierPage.SCRIPT).map { it.groupValues[1] }.toSet()
        assertTrue(named.size > 50)
        assertEquals(emptySet(), named - script)
        Regex("""CHECKS = \{(.*?)};""").find(VerifierPage.SCRIPT)!!.groupValues[1].let { Regex(""":'(\w+)'""").findAll(it) }
            .forEach { assertTrue("check_${it.groupValues[1]}" in script, it.value) }
        val page = VerifierPage.html("en", true, null)
        val marked = Regex("""data-t(?:-[a-z-]+)?="(\w+)"""").findAll(page).map { it.groupValues[1] }.toSet()
        assertEquals(emptySet(), marked - script, "the script words them again after a switch")
        VerifierPresets.all.forEach { p -> assertTrue("group_${p.group}" in messages && "preset_${p.text}" in messages && "preset_${p.text}_detail" in messages, p.id) }
        StandardVerifier.WALLET_ERRORS.forEach { assertTrue("wallet_$it" in script, it) }
    }

    @Test
    fun languagesAreMatchedByTagAndPreference() {
        mapOf(
            "zh" to "zh-TW", "zh-Hant-HK" to "zh-TW", "zh-HK" to "zh-TW", "zh-Hant-MY" to "zh-TW", "zh-Hans" to "zh-CN", "zh-cn" to "zh-CN",
            "zh-SG" to "zh-CN", "zh_CN" to "zh-CN", "en-GB" to "en", "ja-JP" to "ja", "KO" to "ko", "fr" to null, "" to null, null to null, "../en" to null,
        ).forEach { (tag, language) -> assertEquals(language, VerifierText.match(tag), "$tag") }
        assertEquals("zh-TW", VerifierText.negotiate(emptyList()))
        assertEquals("zh-TW", VerifierText.negotiate(listOf("*")))
        assertEquals("en", VerifierText.negotiate(listOf("fr", "*")))
        assertEquals("ja", VerifierText.negotiate(listOf("fr", "ja-JP", "en")))
    }

    @Test
    fun messagesAreWordedWithTheirArguments() {
        val msg = Msg("with_detail", Msg("tw_missing", listOf("name", "%1\$s")), 3)
        assertEquals("Not disclosed: name, %1\$s (3)", msg.text("en"))
        assertEquals("沒有揭露：name、%1\$s（3）", msg.text("zh-TW"))
        assertEquals("""{"key":"with_detail","args":[{"key":"tw_missing","args":[["name","%1${'$'}s"]]},3]}""", msg.json().toString())
    }

    @Test
    fun coreSpeaksTheLanguageOfTheRunningCheckOnly() = runBlocking<Unit> {
        VerifierText.install()
        val key = "core_field_family_name".takeIf { it in CoreStrings.ZH } ?: CoreStrings.ZH.keys.first()
        VerifierText.languages.map { language ->
            async { VerifierText.withLanguage(language) { repeat(20) { delay(1); assertEquals(VerifierText.coreMessages(language)[key], ct(key), language) } } }
        }.awaitAll()
        assertEquals(CoreStrings.ZH[key], ct(key), "outside a check core stays as it was")
    }

    @Test
    fun thePageFollowsTheParameterTheCookieAndTheBrowser() = testApplication {
        application { module(server()) }
        fun title(language: String) = "<h1 data-t=\"page_title\">${VerifierText.text(language, "page_title")}</h1>"
        suspend fun page(path: String = "/verify", accept: String? = null, cookie: String? = null): HttpResponse =
            client.get(path) { accept?.let { header("Accept-Language", it) }; cookie?.let { header("Cookie", "${VerifierText.COOKIE}=$it") } }
        suspend fun assertLanguage(language: String, r: HttpResponse) {
            val html = r.bodyAsText()
            assertTrue("<html lang=\"$language\">" in html && title(language) in html, language)
            assertEquals(language, r.headers["Content-Language"])
            assertEquals("Accept-Language, Cookie", r.headers["Vary"])
        }
        assertLanguage("zh-TW", page())
        assertLanguage("ja", page(accept = "fr;q=1, en;q=0.5, ja-JP;q=0.8"))
        assertLanguage("en", page(accept = "fr, de;q=0.5"))
        assertLanguage("zh-CN", page(accept = "ja;q=0, zh-Hans-CN"))
        assertLanguage("ko", page(accept = "ja", cookie = "ko"))
        assertLanguage("en", page("/verify?lang=en", accept = "ja", cookie = "ko"))
        assertLanguage("ja", page("/verify?lang=xx", accept = "ja", cookie = "<b>"))

        VerifierText.languages.forEach { language ->
            val html = page("/verify?lang=$language").bodyAsText()
            assertFalse(Regex("""data-t="\w+"></""").containsMatchIn(html), "$language: every marked element has its text")
            val embedded = html.substringAfter("id=\"messages\">").substringBefore("</script>")
            assertEquals(VerifierText.scriptMessages(language), Json.parseToJsonElement(embedded))
            assertEquals(VerifierText.scriptMessages(language), Json.parseToJsonElement(client.get("/verify/i18n/$language.json").bodyAsText()))
            val privacy = page("/verify/privacy?lang=$language").bodyAsText()
            assertTrue("<html lang=\"$language\">" in privacy && VerifierText.text(language, "privacy_1").take(20) in privacy, language)
            assertFalse(">privacy_" in privacy, language)
        }
        assertEquals(HttpStatusCode.NotFound, client.get("/verify/i18n/core/en.json").status)
        assertEquals(HttpStatusCode.NotFound, client.get("/verify/i18n/xx.json").status)

        val han = Regex("\\p{IsHan}")
        assertFalse(han.containsMatchIn(VerifierPage.SCRIPT), "the script has no text of its own")
        val english = Json.parseToJsonElement(client.get("/api/vp/presets?lang=en").bodyAsText()).jsonObject
        english["presets"]!!.jsonArray.map { it.jsonObject }.forEach { p ->
            assertFalse(listOf("group", "title", "detail").any { han.containsMatchIn(p[it]!!.jsonPrimitive.content) }, p.toString())
        }
        assertNotEquals(Json.parseToJsonElement(client.get("/api/vp/presets?lang=ja").bodyAsText()).jsonObject["catalog"], english["catalog"])
    }
}
