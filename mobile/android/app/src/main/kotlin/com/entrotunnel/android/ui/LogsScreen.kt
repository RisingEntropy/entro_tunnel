package com.entrotunnel.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.entrotunnel.android.core.Native
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val KEEP = 2000

private data class Line(val seq: Long, val text: String)

@Composable
fun LogsScreen() {
    var lines by remember { mutableStateOf(emptyList<Line>()) }
    val list = rememberLazyListState()
    @Suppress("DEPRECATION") // the replacement is suspend-only and gains nothing here
    val clipboard = LocalClipboardManager.current

    LaunchedEffect(Unit) {
        var next = 0L
        while (true) {
            val chunk = Native.logs(next)
            next = chunk.next
            if (chunk.lines.isNotEmpty()) {
                // Follow the end, unless the user has scrolled up to read.
                val follow = !list.canScrollForward && !list.isScrollInProgress
                val first = chunk.next - chunk.lines.size
                lines = (lines + chunk.lines.mapIndexed { i, s -> Line(first + i, s) }).takeLast(KEEP)
                // On its own: a touch cancels the scrolling, which must not end this loop.
                if (follow) launch { list.scrollToItem(lines.lastIndex) }
            }
            delay(1_000)
        }
    }

    Column(Modifier.fillMaxSize().padding(horizontal = 12.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("Logs", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
            TextButton({ clipboard.setText(AnnotatedString(lines.joinToString("\n") { it.text })) }, enabled = lines.isNotEmpty()) { Text("Copy") }
            TextButton({ Native.clearLogs(); lines = emptyList() }) { Text("Clear") }
        }
        if (lines.isEmpty()) Hint("Nothing logged yet. Connect to see what the engine is doing.")
        LazyColumn(Modifier.weight(1f), list, verticalArrangement = Arrangement.spacedBy(2.dp)) {
            // Keyed, so that the view stays put while old lines are dropped.
            items(lines, key = { it.seq }) { line ->
                Text(line.text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
