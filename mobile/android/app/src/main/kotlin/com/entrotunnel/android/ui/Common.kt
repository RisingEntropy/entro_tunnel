package com.entrotunnel.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.util.Locale

/** A scrolling page of cards. */
@Composable
fun Page(content: @Composable ColumnScope.() -> Unit) = Column(
    Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
    content = content,
)

@Composable
fun Section(title: String? = null, content: @Composable ColumnScope.() -> Unit) = Card(Modifier.fillMaxWidth()) {
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (title != null) Text(title, style = MaterialTheme.typography.titleSmall)
        content()
    }
}

@Composable
fun Hint(text: String, error: Boolean = false) = Text(
    text,
    style = MaterialTheme.typography.bodySmall,
    color = if (error) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
)

@Composable
fun LabeledSwitch(label: String, hint: String?, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) = Row(
    Modifier.fillMaxWidth().toggleable(checked, enabled, Role.Switch, onValueChange = onChange),
    horizontalArrangement = Arrangement.spacedBy(12.dp),
    verticalAlignment = Alignment.CenterVertically,
) {
    Column(Modifier.weight(1f)) {
        Text(label)
        if (hint != null) Hint(hint)
    }
    Switch(checked, onCheckedChange = null, enabled = enabled)
}

/** One-line text field. [error] is shown below it when non-null. */
@Composable
fun Field(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    error: String? = null,
    enabled: Boolean = true,
    type: KeyboardType = KeyboardType.Text,
    onChange: (String) -> Unit,
) = OutlinedTextField(
    value, onChange, modifier.fillMaxWidth(),
    enabled = enabled,
    label = { Text(label) },
    placeholder = { Text(placeholder) },
    supportingText = error?.let { { Text(it) } },
    isError = error != null,
    singleLine = true,
    keyboardOptions = KeyboardOptions(KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = type),
)

/** Like [Field], hidden until revealed; the keyboard is told not to learn it. */
@Composable
fun SecretField(label: String, value: String, error: String?, onChange: (String) -> Unit) {
    var shown by remember { mutableStateOf(false) }
    OutlinedTextField(
        value, onChange, Modifier.fillMaxWidth(),
        label = { Text(label) },
        supportingText = error?.let { { Text(it) } },
        isError = error != null,
        singleLine = true,
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
        trailingIcon = { TextButton({ shown = !shown }) { Text(if (shown) "Hide" else "Show") } },
    )
}

/** A labelled drop-down. [options] are (value, label) pairs. */
@Composable
fun <T> Picker(
    label: String?,
    value: T,
    options: List<Pair<T, String>>,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    fallback: String = "—",
    onPick: (T) -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    Column(modifier) {
        if (label != null) Hint(label)
        Box {
            OutlinedButton({ open = true }, Modifier.fillMaxWidth(), enabled = enabled && options.isNotEmpty()) {
                Text(
                    options.firstOrNull { it.first == value }?.second ?: fallback,
                    Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
                Icon(Icons.Filled.ArrowDropDown, null)
            }
            DropdownMenu(open, { open = false }) {
                options.forEach { (v, text) ->
                    DropdownMenuItem({ Text(text) }, onClick = { open = false; onPick(v) })
                }
            }
        }
    }
}

@Composable
fun Confirm(title: String, text: String, action: String, onDismiss: () -> Unit, onConfirm: () -> Unit) = AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(title) },
    text = { Text(text) },
    confirmButton = { TextButton({ onDismiss(); onConfirm() }) { Text(action) } },
    dismissButton = { TextButton(onDismiss) { Text("Cancel") } },
)

fun formatBytes(n: Long): String {
    if (n < 1024) return "$n B"
    var v = n / 1024.0
    var unit = 0
    while (v >= 1024 && unit < 3) { v /= 1024; unit++ }
    return String.format(Locale.US, "%.1f %s", v, listOf("KB", "MB", "GB", "TB")[unit])
}

fun formatDuration(secs: Long): String = when {
    secs >= 3600 -> String.format(Locale.US, "%d:%02d:%02d", secs / 3600, secs / 60 % 60, secs % 60)
    else -> String.format(Locale.US, "%d:%02d", secs / 60, secs % 60)
}
