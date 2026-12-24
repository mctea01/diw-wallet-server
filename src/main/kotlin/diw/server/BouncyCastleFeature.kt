package diw.server

import org.graalvm.nativeimage.hosted.Feature
import org.graalvm.nativeimage.hosted.RuntimeReflection

/**
 * Makes every algorithm of the BouncyCastle provider usable in the native executable (`--features`, build.gradle.kts).
 * The provider names its algorithm classes as strings and creates them by reflection when one is asked for, so
 * without this the executable knows the algorithms but cannot create them: every signature checked through the
 * provider fails, from CMS and time stamps to travel document security objects (`diw-server crypto-check` shows it).
 * The classes are read from the provider at build time, so a newer BouncyCastle needs no change here. Only the
 * native image builder loads this class; the JVM distribution never does.
 */
class BouncyCastleFeature : Feature {
    override fun beforeAnalysis(access: Feature.BeforeAnalysisAccess) {
        val providerClass = access.findClassByName(PROVIDER) ?: return
        val provider = providerClass.getDeclaredConstructor().newInstance() as java.security.Provider
        for (service in provider.services) {
            val type = access.findClassByName(service.className) ?: continue
            RuntimeReflection.register(type)
            RuntimeReflection.register(*type.declaredConstructors)
        }
    }

    private companion object {
        const val PROVIDER = "org.bouncycastle.jce.provider.BouncyCastleProvider"
    }
}
