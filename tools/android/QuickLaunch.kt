package com.follow.clash

import android.app.Activity
import com.follow.clash.common.GlobalState
import io.flutter.plugin.common.MethodChannel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal class QuickLaunch(private val activity: Activity) {
    // Each onNewIntent joins the same foreground handoff. The service's own
    // arbiter decides which request wins, even if the Activity times out.
    private var pending = 0

    fun dispatch(action: suspend () -> Unit) {
        pending++
        val request = GlobalState.launch {
            try {
                action()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                GlobalState.log("Quick action failed: " + e.javaClass.simpleName)
            }
        }
        GlobalState.launch(Dispatchers.Main.immediate) {
            if (withTimeoutOrNull(HANDOFF_MS) { request.join() } == null) {
                GlobalState.log("Quick action timed out")
            }
            if (--pending == 0 && !activity.isFinishing && !activity.isDestroyed) activity.finish()
        }
    }

    companion object {
        private const val HANDOFF_MS = 10_000L

        suspend fun startFlutter(channel: MethodChannel) {
            val reply = CompletableDeferred<Unit>()
            withContext(Dispatchers.Main.immediate) {
                channel.invokeMethod("start", null, object : MethodChannel.Result {
                    override fun success(result: Any?) { reply.complete(Unit) }
                    override fun error(code: String, message: String?, details: Any?) { reply.complete(Unit) }
                    override fun notImplemented() { reply.complete(Unit) }
                })
            }
            // A detached engine might never reply. Bound the wait without
            // cancelling service startup or a pending Android permission prompt.
            withTimeoutOrNull(HANDOFF_MS) { reply.await() }
        }
    }
}
