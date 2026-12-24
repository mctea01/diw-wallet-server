package diw.server

import diw.wallet.core.i18n.CoreText
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.acceptLanguageItems
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.util.concurrent.ConcurrentHashMap

/**
 * A message of the web verifier: a key of `i18n/<language>.json` and its arguments (text, numbers, other messages, or a
 * list of these). It is worded only when it is shown, so the page can show it again in another language.
 */
data class Msg(val args: List<Any>, val key: String) {
    /** A list given here is one argument, joined when it is worded. */
    constructor(key: String, vararg args: Any) : this(args.toList(), key)

    fun text(language: String): String = VerifierText.text(language, key, args)

    /** The key and arguments as the page words them itself. */
    fun json(): JsonObject = buildJsonObject {
        put("key", key)
        if (args.isNotEmpty()) put("args", element(args))
    }

    private fun element(arg: Any): JsonElement = when (arg) {
        is Msg -> arg.json()
        is List<*> -> JsonArray(arg.map { element(it!!) })
        is Number -> JsonPrimitive(arg)
        else -> JsonPrimitive(arg.toString())
    }
}

/** Puts [msg] worded in [language] as [name], and its key and arguments as [name]Msg. */
internal fun JsonObjectBuilder.put(name: String, msg: Msg, language: String) {
    put(name, msg.text(language))
    put("${name}Msg", msg.json())
}

/**
 * The languages of the web verifier (docs/DESIGN.md 3.6). The page's own text is in `src/main/resources/i18n/`; the
 * wording of the checks comes from the wallet's string resources, which the build puts under `i18n/core/`, so the wallet
 * and the server share one translation.
 */
object VerifierText {
    /** What a client that names no language gets, as before the page was translated. */
    const val DEFAULT = "zh-TW"
    /** What a client gets whose languages the page does not have. */
    const val FALLBACK = "en"
    const val COOKIE = "diw_verify_lang"

    /** The page's languages in the order of its menu. */
    val languages = listOf("en", "zh-TW", "zh-CN", "ja", "ko")

    private val pages = ConcurrentHashMap<String, Map<String, String>>()
    private val cores = ConcurrentHashMap<String, Map<String, String>>()
    private val current = ThreadLocal<String?>()
    private val PLACEHOLDER = Regex("%(\\d)\\\$s")
    /** Text the server puts into its pages and the preset list itself; the script never words it. */
    private val SERVER_ONLY = Regex("(preset|param|group|privacy)_.+")

    private fun load(path: String): Map<String, String> {
        val text = VerifierText::class.java.getResourceAsStream(path)?.use { it.readBytes().decodeToString() } ?: return emptyMap()
        return (Json.parseToJsonElement(text) as JsonObject).mapValues { it.value.jsonPrimitive.content }
    }

    fun messages(language: String): Map<String, String> = pages.getOrPut(language) { load("/i18n/$language.json") }

    /** The wallet core's messages in [language]. */
    fun coreMessages(language: String): Map<String, String> = cores.getOrPut(language) { load("/i18n/core/$language.json") }

    fun text(language: String, key: String, args: List<Any> = emptyList()): String {
        val pattern = messages(language)[key] ?: messages(FALLBACK)[key] ?: return key
        return PLACEHOLDER.replace(pattern) { m -> args.getOrNull(m.groupValues[1].toInt() - 1)?.let { word(language, it) } ?: m.value }
    }

    private fun word(language: String, arg: Any): String = when (arg) {
        is Msg -> arg.text(language)
        is List<*> -> arg.joinToString(text(language, "sep_list")) { word(language, it!!) }
        else -> arg.toString()
    }

    /** The messages the page's script words, as JSON. */
    fun scriptMessages(language: String): JsonObject =
        JsonObject((messages(FALLBACK) + messages(language)).filterKeys { !SERVER_ONLY.matches(it) }.mapValues { JsonPrimitive(it.value) })

    /** The page language that serves the BCP 47 tag [tag], or null. Chinese goes by script, then by region. */
    fun match(tag: String?): String? {
        val parts = tag?.trim()?.lowercase()?.split('-', '_')?.takeIf { it.first().isNotEmpty() } ?: return null
        languages.firstOrNull { it.lowercase() == parts.joinToString("-") }?.let { return it }
        if (parts.first() == "zh") {
            val simplified = "hans" in parts || ("hant" !in parts && parts.any { it == "cn" || it == "sg" || it == "my" })
            return if (simplified) "zh-CN" else "zh-TW"
        }
        return languages.firstOrNull { it.lowercase().substringBefore('-') == parts.first() }
    }

    /**
     * The language of [accepted], an Accept-Language list in order of preference: the first one the page has, English
     * when it has none of them, and [DEFAULT] when the client names none.
     */
    fun negotiate(accepted: List<String>): String {
        val named = accepted.filter { it.isNotBlank() && it != "*" }
        return named.firstNotNullOfOrNull { match(it) } ?: if (named.isEmpty()) DEFAULT else FALLBACK
    }

    /** Lets core word its messages in the language of the running [withLanguage]; anywhere else it stays as it was. */
    fun install() {
        CoreText.resolver = { key -> current.get()?.let { coreMessages(it)[key] ?: coreMessages(FALLBACK)[key] } }
    }

    /** Runs [block] with core's messages in [language]. */
    suspend fun <T> withLanguage(language: String, block: suspend () -> T): T =
        withContext(current.asContextElement(language)) { block() }
}

/**
 * The language to answer in: [asked] (a request body's own `lang`), the `lang` parameter, the page's cookie, then the
 * browser's languages.
 */
internal fun ApplicationCall.language(asked: String? = null): String =
    VerifierText.match(asked) ?: askedLanguage() ?: VerifierText.match(request.cookies[VerifierText.COOKIE])
        ?: VerifierText.negotiate(request.acceptLanguageItems().filter { it.quality > 0 }.map { it.value })

/** The language the request's `lang` parameter names, or null. */
internal fun ApplicationCall.askedLanguage(): String? = VerifierText.match(request.queryParameters["lang"])
