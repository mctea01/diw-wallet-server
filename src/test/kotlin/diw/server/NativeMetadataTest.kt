package diw.server

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The native image takes the metadata of the UniFFI bindings from the wallet core jar (generated there from the
 * bindings); this server's own metadata no longer lists them. Checks that it is on the class path and registers the
 * callback methods JNA invokes by reflection, the receipt issuer included (missing in 0.5.19).
 */
class NativeMetadataTest {
    @Test
    fun theWalletCoreMetadataRegistersEveryCallbackMethod() {
        val url = assertNotNull(javaClass.classLoader.getResource("META-INF/native-image/diw-wallet/core/reachability-metadata.json"))
        val reflection = Json.parseToJsonElement(url.readText()).jsonObject["reflection"]!!.jsonArray.map { it.jsonObject }
        val callbacks = reflection.filter { it["methods"] != null && (it["type"] as? JsonPrimitive)?.content?.contains(".bindings.") == true }
        assertTrue(callbacks.any { it["type"]!!.jsonPrimitive.content.endsWith("UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0") })
        for (entry in callbacks) {
            val type = Class.forName(entry["type"]!!.jsonPrimitive.content, false, javaClass.classLoader)
            val listed = entry["methods"]!!.jsonArray.map { m ->
                m.jsonObject["name"]!!.jsonPrimitive.content to m.jsonObject["parameterTypes"]!!.jsonArray.map { it.jsonPrimitive.content }
            }
            for (m in type.declaredMethods.filter { !it.isSynthetic }) {
                assertTrue(m.name to m.parameterTypes.map { it.typeName } in listed, "${type.name}.${m.name} not registered")
            }
        }
    }

    @Test
    fun theServerMetadataLeavesTheBindingsToTheWallet() {
        for (name in listOf("reflect-config.json", "proxy-config.json", "jni-config.json")) {
            val text = assertNotNull(javaClass.classLoader.getResource("META-INF/native-image/diw.server/diw-server/$name")).readText()
            assertTrue("diw.wallet.core.zk.native.bindings." !in text, "$name lists the UniFFI bindings")
        }
    }
}
