@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
package dev.cluvex.zedsecure.ui.servers
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.domain.config.MlmEngineCatalog
import dev.cluvex.zedsecure.domain.config.MlmFreeSources
import dev.cluvex.zedsecure.domain.config.MlmMtProtoProxy
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll

/** MLMVPN engines added in v7 (credit: mlmvpn), Persian descriptions. */
@Composable
fun MlmSheet(onDismiss: () -> Unit, onImportSubscription: (String) -> Unit) {
    val platform = LocalPlatform.current
    var link by remember { mutableStateOf("") }
    var msg by remember { mutableStateOf("") }
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().appVerticalScroll(rememberScrollState()).padding(22.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("موتورهای MLM", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            MlmEngineCatalog.ADDED.forEach { e ->
                Text(e.titleFa, fontWeight = FontWeight.Bold)
                Text(e.whatFa); Text("چطور وصل شوم: " + e.howFa); Text("کی به کار می‌آید: " + e.whenFa)
            }
            OutlinedTextField(link, { link = it }, label = { Text("لینک پروکسی تلگرام tg://proxy") }, modifier = Modifier.fillMaxWidth())
            Button(onClick = {
                val p = MlmMtProtoProxy.parse(link)
                if (p == null) msg = "لینک معتبر نیست" else { platform.copyToClipboard(p.toHttpsLink()); msg = "لینک پروکسی کپی شد؛ در تلگرام بازش کن" }
            }, modifier = Modifier.fillMaxWidth()) { Text("کپی لینک پروکسی تلگرام") }
            Text(MlmFreeSources.WARNING_FA)
            MlmFreeSources.SOURCES.forEach { s ->
                OutlinedButton(onClick = { onImportSubscription(s.url) }, modifier = Modifier.fillMaxWidth()) { Text("وارد کردن: " + s.name) }
            }
            if (msg.isNotEmpty()) Text(msg)
            Text("منبع موتورها: mlmvpn")
        }
    }
}
