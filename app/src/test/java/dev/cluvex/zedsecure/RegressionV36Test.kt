package dev.cluvex.zedsecure
import dev.cluvex.zedsecure.domain.config.PerAppFront
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test
/** v36: front persists fakeip (missing-record errors in v35 log). */
class RegressionV36Test {
    @Test fun frontCacheFileStoresFakeip() {
        val lanes = PerAppFront.lanes(
            mapOf("com.google.android.youtube" to "yt"),
            serverlessProfileIds = setOf("yt"),
            rawInjectedProfileIds = setOf("yt"),
            pureServerlessProfileIds = setOf("yt"),
        )
        val root = Json.parseToJsonElement(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null)
        ).jsonObject
        val cache = root["experimental"]!!.jsonObject["cache_file"]!!.jsonObject
        assertEquals("true", cache["enabled"]!!.jsonPrimitive.content)
        assertEquals("true", cache["store_fakeip"]!!.jsonPrimitive.content)
    }
}
