package com.orvlabs.helm.data

import android.os.SystemClock
import com.orvlabs.helm.BuildConfig
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import okhttp3.Request

/**
 * Is a newer Helm release out? The app and the agent share GitHub's "latest release".
 *
 * Asked while Home is visible, at most every [RECHECK_MS]: Android keeps the app in memory for days, so a check made
 * once per process missed every release published after the app started. A failed ask (offline, GitHub down) is
 * retried at the next call. The tag comes from the `releases/latest` redirect, not from api.github.com, whose
 * 60 calls per hour per IP a carrier's shared address runs out of.
 */
object Releases {
    private const val REPO = "https://github.com/traorecheikh/helm"
    const val APK = "$REPO/releases/latest/download/helm.apk"
    const val RECHECK_MS = 30 * 60_000L

    @Volatile private var answeredAt = 0L
    @Volatile private var newerTag: String? = null

    /** The last answer, without asking. */
    val known: String? get() = newerTag

    private val noRedirect by lazy { Net.client.newBuilder().followRedirects(false).followSslRedirects(false).cache(null).build() }

    /** The tag of a release newer than this app (e.g. `v3.0.4`), or null. */
    suspend fun newer(now: Long = SystemClock.elapsedRealtime()): String? {
        if (answeredAt != 0L && now - answeredAt < RECHECK_MS) return newerTag
        val latest = latestTag() ?: return newerTag
        answeredAt = now
        newerTag = latest.takeIf { isNewer(it, BuildConfig.VERSION_NAME) }
        return newerTag
    }

    private suspend fun latestTag(): String? = try {
        runInterruptible(Dispatchers.IO) {
            noRedirect.newCall(Request.Builder().url("$REPO/releases/latest").build()).execute().use { r ->
                if (r.isRedirect) tagOf(r.header("Location")) else null
            }
        }
    } catch (e: IOException) {
        null
    } catch (e: IllegalArgumentException) {
        null
    }

    private val TAG = Regex("""v?\d+(\.\d+)*""")

    /** `…/releases/tag/v3.0.3` → `v3.0.3`; anything else (no release yet: `…/releases`) → null. */
    internal fun tagOf(location: String?): String? =
        location?.substringAfter("/releases/tag/", "")?.substringBefore('?')?.takeIf { TAG.matches(it) }

    internal fun isNewer(tag: String, current: String): Boolean {
        val a = tag.removePrefix("v").split('.').map { it.toIntOrNull() ?: return false }
        val b = current.split('.').map { it.toIntOrNull() ?: return false }
        for (i in 0 until maxOf(a.size, b.size)) {
            val d = a.getOrElse(i) { 0 } - b.getOrElse(i) { 0 }
            if (d != 0) return d > 0
        }
        return false
    }
}
