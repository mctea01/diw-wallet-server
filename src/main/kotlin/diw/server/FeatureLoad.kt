package diw.server

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** How busy a feature is: [used] of [capacity] taken. A capacity of 0 is a feature that cannot take work now. */
data class FeatureLoad(val used: Int, val capacity: Int) {
    val full: Boolean get() = used >= capacity

    val ratio: Double get() = if (capacity <= 0) 1.0 else used.toDouble() / capacity

    fun toJson(): JsonObject = buildJsonObject { put("used", used); put("capacity", capacity) }

    override fun toString() = "$used/$capacity"

    companion object {
        val FULL = FeatureLoad(0, 0)

        /** The load a member reported; null for anything but two whole numbers from 0. */
        fun parse(e: JsonElement?): FeatureLoad? {
            val o = e as? JsonObject ?: return null
            fun number(key: String) = (o[key] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull?.takeIf { it >= 0 }
            return FeatureLoad(number("used") ?: return null, number("capacity") ?: return null)
        }

        /** Several members' loads as one; null for none. */
        fun sum(loads: List<FeatureLoad>): FeatureLoad? {
            if (loads.isEmpty()) return null
            fun total(of: (FeatureLoad) -> Int) = loads.sumOf { of(it).toLong() }.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            return FeatureLoad(total { it.used }, total { it.capacity })
        }
    }
}

/** Whether a request may run: [RATE_LIMITED] when its own client asked too often, [BUSY] when the whole server has no room. */
enum class Admission { OK, RATE_LIMITED, BUSY }

/** Requests allowed per client address and in all, counted anew each [window]. */
class WindowAllowance(
    private val perAddress: Int,
    private val total: Int,
    private val window: Duration,
    private val clock: () -> Instant = { Clock.System.now() },
) {
    private val counts = HashMap<String, Int>()
    private var used = 0
    private var windowStart = clock()

    /** Takes one request from [address]'s allowance. Its own limit is told first, so another server is no way around it. */
    fun admit(address: String): Admission = synchronized(counts) {
        roll()
        val n = counts[address] ?: 0
        if (n >= perAddress) return Admission.RATE_LIMITED
        if (used >= total) return Admission.BUSY
        counts[address] = n + 1
        used++
        Admission.OK
    }

    fun load(): FeatureLoad = synchronized(counts) {
        roll()
        FeatureLoad(used, total)
    }

    private fun roll() {
        val now = clock()
        if (now - windowStart < window) return
        counts.clear()
        used = 0
        windowStart = now
    }
}

/**
 * The loads other members reported, by member and feature (DESIGN 4.2). A load counts for [KEEP]; a member is asked
 * at most once in that time, and once in [RETRY] after it gave no answer.
 */
class MemberLoads(private val clock: Clock = Clock.System) {
    private val loads = ConcurrentHashMap<Pair<String, String>, Pair<Instant, FeatureLoad>>()
    private val nextAsk = ConcurrentHashMap<String, Instant>()
    private val asking = ConcurrentHashMap<String, Mutex>()

    /** [member]'s load for [feature] while it is recent; null when unknown. */
    fun known(member: String, feature: String): FeatureLoad? =
        loads[member to feature]?.takeIf { clock.now() - it.first < KEEP }?.second

    fun note(member: String, feature: String, load: FeatureLoad) {
        loads[member to feature] = clock.now() to load
    }

    /** Forgets what [member] reported, as it gave no usable answer. */
    fun failed(member: String) {
        loads.keys.removeIf { it.first == member }
        nextAsk[member] = clock.now() + RETRY
    }

    /** [known], or what [ask] tells within [timeout]; requests that need the same member's load wait for one question. */
    suspend fun of(member: String, feature: String, timeout: Duration, ask: suspend () -> Map<String, FeatureLoad>?): FeatureLoad? {
        known(member, feature)?.let { return it }
        if (!due(member)) return null
        asking.getOrPut(member) { Mutex() }.withLock {
            if (known(member, feature) == null && due(member)) {
                val answer = withTimeoutOrNull(timeout) { ask() }
                if (answer == null) {
                    failed(member)
                } else {
                    nextAsk[member] = clock.now() + KEEP
                    answer.forEach { (name, load) -> note(member, name, load) }
                }
            }
        }
        return known(member, feature)
    }

    private fun due(member: String) = nextAsk[member]?.let { clock.now() >= it } ?: true

    companion object {
        val KEEP = 15.seconds
        val RETRY = 60.seconds
    }
}
